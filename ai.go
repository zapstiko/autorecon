package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// AI triage
//
// Sends the consolidated scan findings to any OpenAI-compatible chat
// completions endpoint (OpenAI, OpenRouter, Groq, Together, Ollama, LM
// Studio...) and writes the model's triage to ai_triage.md.
//
// Environment:
//   OPENAI_API_KEY   (required)
//   OPENAI_BASE_URL  (optional, default https://api.openai.com/v1)
//   OPENAI_MODEL     (optional, default gpt-4o-mini)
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

// aiTriage is the entry point called from runScan.
func aiTriage(target, outDir string) {
	key := os.Getenv("OPENAI_API_KEY")
	if key == "" {
		fmt.Println("[!] AI triage skipped: OPENAI_API_KEY is not set")
		return
	}

	base := strings.TrimRight(getenv("OPENAI_BASE_URL", "https://api.openai.com/v1"), "/")
	model := getenv("OPENAI_MODEL", "gpt-4o-mini")

	userPrompt := buildTriagePrompt(target, outDir)
	if userPrompt == "" {
		fmt.Println("[!] AI triage skipped: no findings collected")
		return
	}

	fmt.Printf("[*] AI triage: sending findings to %s (model: %s)\n", base, model)

	payload, err := json.Marshal(chatRequest{
		Model: model,
		Messages: []chatMessage{
			{Role: "system", Content: aiSystemPrompt},
			{Role: "user", Content: userPrompt},
		},
		Temperature: 0.2,
	})
	if err != nil {
		fmt.Printf("[-] AI triage failed: %v\n", err)
		return
	}

	req, err := http.NewRequest(http.MethodPost, base+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		fmt.Printf("[-] AI triage failed: %v\n", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)

	client := &http.Client{Timeout: 180 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("[-] AI triage failed: %v\n", err)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))

	var parsed chatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		fmt.Printf("[-] AI triage: failed to parse response (HTTP %d)\n", resp.StatusCode)
		return
	}
	if parsed.Error != nil {
		fmt.Printf("[-] AI triage: API error: %s\n", parsed.Error.Message)
		return
	}
	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		fmt.Printf("[-] AI triage: empty response (HTTP %d)\n", resp.StatusCode)
		return
	}

	content := parsed.Choices[0].Message.Content
	out := fmt.Sprintf("# AI Triage — %s\n\n_Generated %s with %s_\n\n%s\n",
		target, time.Now().Format("2006-01-02 15:04:05"), model, content)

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
