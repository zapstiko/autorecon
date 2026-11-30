package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Secrets & sensitive-data detection
//
// Scans all crawled output (waybackurls, katana JSON, dirsearch) plus the
// bodies of up to maxJSFiles linked JavaScript files for credential
// patterns: cloud keys, OAuth tokens, JWTs, private keys, internal
// endpoints. Output goes to secrets.txt.
// ---------------------------------------------------------------------------

const (
	maxJSFiles        = 50
	jsFetchWorkers    = 8
	jsMaxBodyBytes    = 2 << 20
	maxHitsPerPattern = 25
)

var urlExtractRe = regexp.MustCompile(`https?://[^\s"'<>()\\]+`)

type secretPattern struct {
	Name     string
	Severity string
	Re       *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"AWS Access Key ID", "HIGH", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"AWS Secret Key (contextual)", "HIGH", regexp.MustCompile(`(?i)aws.{0,30}?["'][0-9a-zA-Z/+]{40}["']`)},
	{"Google API Key", "HIGH", regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`)},
	{"Google OAuth Client ID", "MEDIUM", regexp.MustCompile(`[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com`)},
	{"GitHub Token (classic)", "HIGH", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`)},
	{"GitHub Token (fine-grained)", "HIGH", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{60,}`)},
	{"GitLab PAT", "HIGH", regexp.MustCompile(`glpat-[A-Za-z0-9_\-]{20,}`)},
	{"Slack Token", "HIGH", regexp.MustCompile(`xox[abprs]-[A-Za-z0-9\-]{10,}`)},
	{"Slack Webhook", "HIGH", regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Za-z0-9_]{5,}/B[A-Za-z0-9_]{5,}/[A-Za-z0-9]{10,}`)},
	{"Stripe Secret Key", "HIGH", regexp.MustCompile(`sk_(live|test)_[0-9a-zA-Z]{20,}`)},
	{"Stripe Publishable Key (live)", "MEDIUM", regexp.MustCompile(`pk_live_[0-9a-zA-Z]{20,}`)},
	{"SendGrid API Key", "HIGH", regexp.MustCompile(`SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}`)},
	{"Twilio API Key", "HIGH", regexp.MustCompile(`SK[0-9a-f]{32}`)},
	{"Mailgun API Key", "HIGH", regexp.MustCompile(`key-[0-9a-zA-Z]{32}`)},
	{"Telegram Bot Token", "HIGH", regexp.MustCompile(`[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}`)},
	{"OpenAI API Key", "HIGH", regexp.MustCompile(`sk-[A-Za-z0-9_\-]{40,}`)},
	{"JWT", "MEDIUM", regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}`)},
	{"Private Key Block", "CRITICAL", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----`)},
	{"Heroku API Key", "HIGH", regexp.MustCompile(`(?i)heroku.{0,25}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)},
	{"Firebase Database URL", "MEDIUM", regexp.MustCompile(`[a-z0-9\-]+\.firebaseio\.com|[a-z0-9\-]+\.firebasedatabase\.app`)},
	{"S3 Bucket Reference", "MEDIUM", regexp.MustCompile(`[a-z0-9\-]+\.s3[.\-]amazonaws\.com|s3://[a-z0-9\-_]+`)},
	{"Bearer Token", "HIGH", regexp.MustCompile(`(?i)bearer\s+[a-z0-9._~+/=\-]{20,}`)},
	{"Authorization Header", "HIGH", regexp.MustCompile(`(?i)(authorization|proxy-authorization)['"]?\s*[:=]\s*['"][^"'\n]{16,}['"]`)},
	{"API Key Assignment", "HIGH", regexp.MustCompile(`(?i)(api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|app[_-]?secret)['"]?\s*[:=]\s*['"][A-Za-z0-9_\-+/=.]{16,}['"]`)},
	{"Password Literal", "HIGH", regexp.MustCompile(`(?i)(password|passwd|pwd|db_pass)['"]?\s*[:=]\s*['"][^"'\n\s]{8,}['"]`)},
	{"Internal Endpoint", "INFO", regexp.MustCompile(`https?://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|[a-z0-9\-]+\.(?:local|internal|corp|intranet))`)},
	{"Email Address", "INFO", regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)},
}

var falsePositiveHints = []string{
	"example", "xxxxx", "sample", "dummy", "placeholder",
	"changeme", "change-me", "your_", "your-", "your ",
	"<", ">", "{{", "}}", "%s", "$(", "insert_", "todo",
}

func isLikelyFalsePositive(match string) bool {
	lower := strings.ToLower(match)
	for _, hint := range falsePositiveHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

type textSource struct {
	Name    string
	Content string
}

type secretHit struct {
	Severity string
	Pattern  string
	Match    string
	Source   string
}

// detectSecrets is the entry point called from runScan.
func detectSecrets(target, outDir string) {
	base := getBaseTarget(target)

	var sources []textSource
	for _, name := range []string{"wayback.txt", "katana.txt", "dirsearch.txt"} {
		path := filepath.Join(outDir, name)
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			sources = append(sources, textSource{Name: name, Content: string(data)})
		}
	}
	if len(sources) == 0 {
		fmt.Println("[!] Secrets detection skipped: no crawled content")
		return
	}

	jsURLs := collectJSURLs(sources, base, maxJSFiles)
	if len(jsURLs) > 0 {
		fmt.Printf("[*] Secrets detection: scanning output files + %d JavaScript file(s)\n", len(jsURLs))
	} else {
		fmt.Println("[*] Secrets detection: scanning output files")
	}

	sources = append(sources, fetchJSBodies(jsURLs)...)

	hits := runSecretScan(sources)
	writeSecretsReport(target, outDir, hits, len(jsURLs))
}

func isJSURL(u string) bool {
	if i := strings.IndexAny(u, "?#"); i != -1 {
		u = u[:i]
	}
	return strings.HasSuffix(strings.ToLower(u), ".js")
}

// collectJSURLs pulls JavaScript URLs out of crawled content, prioritizing
// same-host files (first-party bundles leak the most interesting secrets).
func collectJSURLs(sources []textSource, base string, limit int) []string {
	seen := make(map[string]bool)
	var sameHost, others []string

	for _, s := range sources {
		for _, u := range urlExtractRe.FindAllString(s.Content, -1) {
			u = strings.TrimRight(u, ".,;)")
			if !isJSURL(u) || seen[u] {
				continue
			}
			seen[u] = true
			if strings.Contains(u, base) {
				sameHost = append(sameHost, u)
			} else {
				others = append(others, u)
			}
		}
	}

	out := append(sameHost, others...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func fetchJSBodies(urls []string) []textSource {
	if len(urls) == 0 {
		return nil
	}

	client := &http.Client{Timeout: 20 * time.Second}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, jsFetchWorkers)
		out []textSource
	)

	for _, u := range urls {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			req, err := http.NewRequest(http.MethodGet, url, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; autorecon/2.0)")

			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return
			}

			body, err := io.ReadAll(io.LimitReader(resp.Body, jsMaxBodyBytes))
			if err != nil || len(body) < 200 {
				return
			}

			mu.Lock()
			out = append(out, textSource{Name: url, Content: string(body)})
			mu.Unlock()
		}(u)
	}
	wg.Wait()
	return out
}

func runSecretScan(sources []textSource) []secretHit {
	patternCounts := make(map[string]int)
	seenHits := make(map[string]bool)
	var hits []secretHit

	for _, src := range sources {
		for _, p := range secretPatterns {
			if patternCounts[p.Name] >= maxHitsPerPattern {
				continue
			}

			matches := p.Re.FindAllString(src.Content, -1)
			seenLocal := make(map[string]bool)

			for _, m := range matches {
				if len(m) > 200 {
					m = m[:200]
				}
				if seenLocal[m] || seenHits[p.Name+"|"+m] {
					continue
				}
				seenLocal[m] = true

				if isLikelyFalsePositive(m) {
					continue
				}

				seenHits[p.Name+"|"+m] = true
				patternCounts[p.Name]++
				hits = append(hits, secretHit{
					Severity: p.Severity,
					Pattern:  p.Name,
					Match:    strings.TrimSpace(m),
					Source:   src.Name,
				})
				if patternCounts[p.Name] >= maxHitsPerPattern {
					break
				}
			}
		}
	}

	sort.Slice(hits, func(i, j int) bool {
		ri, rj := severityRank(hits[i].Severity), severityRank(hits[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if hits[i].Pattern != hits[j].Pattern {
			return hits[i].Pattern < hits[j].Pattern
		}
		return hits[i].Match < hits[j].Match
	})
	return hits
}

func severityRank(s string) int {
	switch s {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

func writeSecretsReport(target, outDir string, hits []secretHit, jsCount int) {
	counts := map[string]int{}

	var b strings.Builder
	b.WriteString("================================================================\n")
	b.WriteString(fmt.Sprintf(" SECRETS & SENSITIVE DATA REPORT — %s\n", target))
	b.WriteString(fmt.Sprintf(" Generated: %s | JS files analyzed: %d\n", time.Now().Format("2006-01-02 15:04:05"), jsCount))
	b.WriteString("================================================================\n")
	b.WriteString(" NOTE: matches are heuristics — verify each finding manually.\n\n")

	if len(hits) == 0 {
		b.WriteString("No secret patterns detected in scanned content.\n")
	}

	for _, h := range hits {
		counts[h.Severity]++
		b.WriteString(fmt.Sprintf("[%s] %s\n", h.Severity, h.Pattern))
		b.WriteString(fmt.Sprintf("  Match : %s\n", h.Match))
		b.WriteString(fmt.Sprintf("  Source: %s\n\n", h.Source))
	}

	b.WriteString("----------------------------------------------------------------\n")
	b.WriteString(fmt.Sprintf("Summary: %d finding(s) — CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d INFO=%d\n",
		len(hits), counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"], counts["LOW"], counts["INFO"]))

	path := filepath.Join(outDir, "secrets.txt")
	if err := os.WriteFile(path, []byte(b.String()), 0644); err != nil {
		fmt.Printf("[-] Failed to write secrets report: %v\n", err)
		return
	}
	fmt.Printf("[+] Secrets detection: %d finding(s) written to secrets.txt (CRITICAL=%d HIGH=%d)\n",
		len(hits), counts["CRITICAL"], counts["HIGH"])
}
