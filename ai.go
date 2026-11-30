package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// AI triage — multi-provider
//
// Sends the consolidated scan findings to an LLM for triage and writes the
// report to ai_triage.md. Supported platforms:
//
//	Anthropic Claude   ANTHROPIC_API_KEY / CLAUDE_API_KEY
//	OpenAI (ChatGPT)   OPENAI_API_KEY
//	DeepSeek           DEEPSEEK_API_KEY
//	Z.AI (GLM)         ZAI_API_KEY / ZHIPU_API_KEY
//	Google Gemini      GEMINI_API_KEY / GOOGLE_API_KEY
//	OpenRouter         OPENROUTER_API_KEY
//	Groq               GROQ_API_KEY
//	Ollama (local)     AI_PROVIDER=ollama (or OLLAMA_HOST set)
//
// If several keys are set, the first provider in the list wins. Force one
// with AI_PROVIDER=<name>, override any model with AI_MODEL, and override
// any endpoint with <PROVIDER>_BASE_URL (e.g. ZAI_BASE_URL).
// ---------------------------------------------------------------------------

const aiSystemPrompt = `You are a senior penetration tester writing triage notes for a colleague.
You are given raw output from an automated recon scan of a single target.
Produce a concise markdown report with exactly these sections:

## Executive Summary
## Priority Targets (ranked, with justification)
## Exposed Secrets Impact
## Likely Noise / False Positives
## Recommended Next Steps

Rules:
- Rank known-exploited (CISA KEV) and critical CVEs first.
- Only reference findings present in the data. Never invent findings.
- If the data is inconclusive, say so explicitly.
- Keep it under 600 words.`

var aiHTTP = &http.Client{Timeout: 180 * time.Second}

type aiProvider struct {
	Name    string   // display name and AI_PROVIDER value
	EnvKeys []string // any of these set -> provider is available
	BaseURL string   // default API base
	Model   string   // default model
	Kind    string   // openai | anthropic | gemini
}

var aiProviders = []aiProvider{
	{Name: "claude", EnvKeys: []string{"ANTHROPIC_API_KEY", "CLAUDE_API_KEY"}, BaseURL: "https://api.anthropic.com", Model: "claude-sonnet-4-5", Kind: "anthropic"},
	{Name: "openai", EnvKeys: []string{"OPENAI_API_KEY"}, BaseURL: "https://api.openai.com/v1", Model: "gpt-4o-mini", Kind: "openai"},
	{Name: "deepseek", EnvKeys: []string{"DEEPSEEK_API_KEY"}, BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-chat", Kind: "openai"},
	{Name: "zai", EnvKeys: []string{"ZAI_API_KEY", "ZHIPU_API_KEY"}, BaseURL: "https://api.z.ai/api/paas/v4", Model: "glm-4.6", Kind: "openai"},
	{Name: "gemini", EnvKeys: []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}, BaseURL: "https://generativelanguage.googleapis.com", Model: "gemini-2.5-flash", Kind: "gemini"},
	{Name: "openrouter", EnvKeys: []string{"OPENROUTER_API_KEY"}, BaseURL: "https://openrouter.ai/api/v1", Model: "openai/gpt-4o-mini", Kind: "openai"},
	{Name: "groq", EnvKeys: []string{"GROQ_API_KEY"}, BaseURL: "https://api.groq.com/openai/v1", Model: "llama-3.3-70b-versatile", Kind: "openai"},
	{Name: "ollama", EnvKeys: []string{"OLLAMA_HOST"}, BaseURL: "http://localhost:11434/v1", Model: "llama3.2", Kind: "openai"},
}

func providerByName(name string) *aiProvider {
	for i := range aiProviders {
		if strings.EqualFold(aiProviders[i].Name, name) {
			return &aiProviders[i]
		}
	}
	return nil
}

func providerNames() string {
	names := make([]string, 0, len(aiProviders))
	for _, p := range aiProviders {
		names = append(names, p.Name)
	}
	return strings.Join(names, ", ")
}

func (p *aiProvider) apiKey() string {
	for _, k := range p.EnvKeys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

// baseURL returns the provider endpoint, honoring <NAME>_BASE_URL overrides
// (e.g. ZAI_BASE_URL=https://open.bigmodel.cn/api/paas/v4 for mainland).
func (p *aiProvider) baseURL() string {
	envName := strings.ToUpper(strings.ReplaceAll(p.Name, "-", "_")) + "_BASE_URL"
	if v := os.Getenv(envName); v != "" {
		return strings.TrimRight(v, "/")
	}
	if p.Name == "ollama" {
		if host := os.Getenv("OLLAMA_HOST"); host != "" {
			host = strings.TrimSpace(host)
			host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
			host = strings.TrimSuffix(host, "/")
			return "http://" + host + "/v1"
		}
	}
	return p.BaseURL
}

// model returns the effective model; AI_MODEL overrides every provider.
func (p *aiProvider) model() string {
	if m := os.Getenv("AI_MODEL"); m != "" {
		return m
	}
	return p.Model
}

// pickProvider resolves which AI platform to use: AI_PROVIDER if set,
// otherwise the first provider whose API key is present in the environment.
func pickProvider() *aiProvider {
	forced := os.Getenv("AI_PROVIDER")

	for i := range aiProviders {
		p := &aiProviders[i]
		if forced != "" {
			if strings.EqualFold(p.Name, forced) {
				if p.apiKey() == "" && p.Name != "ollama" {
					fmt.Printf("[-] AI_PROVIDER=%s but no API key set (expected one of: %s)\n",
						forced, strings.Join(p.EnvKeys, ", "))
					return nil
				}
				return p
			}
			continue
		}
		if p.apiKey() != "" {
			return p
		}
	}

	if forced != "" {
		fmt.Printf("[-] Unknown AI_PROVIDER %q — valid: %s\n", forced, providerNames())
	}
	return nil
}

// ---------------------------------------------------------------------------
// Wire formats
// ---------------------------------------------------------------------------

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type anthropicRequest struct {
	Model     string        `json:"model"`
	MaxTokens int           `json:"max_tokens"`
	System    string        `json:"system"`
	Messages  []chatMessage `json:"messages"`
}

type anthropicResponse struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiRequest struct {
	SystemInstruction *geminiContent  `json:"systemInstruction,omitempty"`
	Contents          []geminiContent `json:"contents"`
	GenerationConfig  struct {
		Temperature float64 `json:"temperature"`
	} `json:"generationConfig"`
}

type geminiResponse struct {
	Candidates []struct {
		Content struct {
			Parts []geminiPart `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// ---------------------------------------------------------------------------
// Provider clients
// ---------------------------------------------------------------------------

func doAIRequest(req *http.Request) ([]byte, error) {
	resp, err := aiHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, oneLine(string(body), 200))
	}
	return body, nil
}

// callOpenAICompatible handles OpenAI, DeepSeek, Z.AI, OpenRouter, Groq,
// Ollama, and any custom OpenAI-compatible endpoint.
func callOpenAICompatible(base, key, model, system, user string) (string, error) {
	payload, err := json.Marshal(chatRequest{
		Model: model,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		Temperature: 0.2,
	})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequest(http.MethodPost, base+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	body, err := doAIRequest(req)
	if err != nil {
		return "", err
	}

	var parsed chatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("failed to parse response: %v", err)
	}
	if parsed.Error != nil {
		return "", fmt.Errorf("API error: %s", parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("empty response")
	}
	return parsed.Choices[0].Message.Content, nil
}

// callAnthropic handles the Anthropic Claude Messages API.
func callAnthropic(base, key, model, system, user string) (string, error) {
	payload, err := json.Marshal(anthropicRequest{
		Model:     model,
		MaxTokens: 4096,
		System:    system,
		Messages:  []chatMessage{{Role: "user", Content: user}},
	})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequest(http.MethodPost, base+"/v1/messages", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", key)
	req.Header.Set("anthropic-version", "2023-06-01")

	body, err := doAIRequest(req)
	if err != nil {
		return "", err
	}

	var parsed anthropicResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("failed to parse response: %v", err)
	}
	if parsed.Error != nil {
		return "", fmt.Errorf("API error: %s", parsed.Error.Message)
	}

	var b strings.Builder
	for _, part := range parsed.Content {
		if part.Type == "text" {
			b.WriteString(part.Text)
		}
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("empty response")
	}
	return b.String(), nil
}

// callGemini handles the Google Gemini generateContent API.
func callGemini(base, key, model, system, user string) (string, error) {
	reqBody := geminiRequest{
		SystemInstruction: &geminiContent{Parts: []geminiPart{{Text: system}}},
		Contents:          []geminiContent{{Role: "user", Parts: []geminiPart{{Text: user}}}},
	}
	reqBody.GenerationConfig.Temperature = 0.2

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}

	endpoint := base + "/v1beta/models/" + url.PathEscape(model) + ":generateContent"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", key)

	body, err := doAIRequest(req)
	if err != nil {
		return "", err
	}

	var parsed geminiResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("failed to parse response: %v", err)
	}
	if parsed.Error != nil {
		return "", fmt.Errorf("API error: %s", parsed.Error.Message)
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("empty response")
	}

	var b strings.Builder
	for _, part := range parsed.Candidates[0].Content.Parts {
		b.WriteString(part.Text)
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("empty response")
	}
	return b.String(), nil
}

// ---------------------------------------------------------------------------
// Triage orchestration
// ---------------------------------------------------------------------------

// aiTriage is the entry point called from runScan.
func aiTriage(target, outDir string) {
	p := pickProvider()
	if p == nil {
		fmt.Println("[!] AI triage skipped: no AI provider key found")
		fmt.Println("[i] Set one of: ANTHROPIC_API_KEY (Claude), OPENAI_API_KEY (ChatGPT),")
		fmt.Println("    DEEPSEEK_API_KEY, ZAI_API_KEY (Z.AI GLM), GEMINI_API_KEY (Gemini),")
		fmt.Println("    OPENROUTER_API_KEY, GROQ_API_KEY — or AI_PROVIDER=ollama for local models")
		return
	}

	key := p.apiKey()
	base := p.baseURL()
	model := p.model()

	userPrompt := buildTriagePrompt(target, outDir)
	if userPrompt == "" {
		fmt.Println("[!] AI triage skipped: no findings collected")
		return
	}

	fmt.Printf("[*] AI triage: provider=%s model=%s\n", p.Name, model)

	var (
		content string
		err     error
	)
	switch p.Kind {
	case "anthropic":
		content, err = callAnthropic(base, key, model, aiSystemPrompt, userPrompt)
	case "gemini":
		content, err = callGemini(base, key, model, aiSystemPrompt, userPrompt)
	default:
		content, err = callOpenAICompatible(base, key, model, aiSystemPrompt, userPrompt)
	}
	if err != nil {
		fmt.Printf("[-] AI triage failed: %v\n", err)
		return
	}
	if strings.TrimSpace(content) == "" {
		fmt.Println("[-] AI triage: empty response")
		return
	}

	out := fmt.Sprintf("# AI Triage — %s\n\n_Generated %s with %s (%s)_\n\n%s\n",
		target, time.Now().Format("2006-01-02 15:04:05"), p.Name, model, content)

	path := filepath.Join(outDir, "ai_triage.md")
	if err := os.WriteFile(path, []byte(out), 0644); err != nil {
		fmt.Printf("[-] Failed to write ai_triage.md: %v\n", err)
		return
	}
	fmt.Println("[+] AI triage written to ai_triage.md")
}

// buildTriagePrompt consolidates the per-tool reports into one prompt.
func buildTriagePrompt(target, outDir string) string {
	sections := []struct {
		Title string
		File  string
		Limit int
	}{
		{"Open TCP ports & services (nmap)", "nmap_tcp.txt", 4000},
		{"UDP scan summary (nmap)", "nmap_udp.txt", 2000},
		{"CVE report (NVD + CISA KEV)", "cve_report.txt", 6000},
		{"Secrets & sensitive data", "secrets.txt", 5000},
		{"Nuclei vulnerability findings", "nuclei.txt", 6000},
		{"Directory brute-force results (dirsearch)", "dirsearch.txt", 2000},
		{"Crawled URLs sample (katana)", "katana.txt", 1500},
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("Target: %s\n\n", target))
	found := false

	for _, s := range sections {
		data, err := os.ReadFile(filepath.Join(outDir, s.File))
		if err != nil {
			continue
		}
		content := strings.TrimSpace(truncate(string(data), s.Limit))
		if content == "" {
			continue
		}
		found = true
		b.WriteString(fmt.Sprintf("### %s\n```\n%s\n```\n\n", s.Title, content))
	}

	if !found {
		return ""
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n... (truncated)"
}
