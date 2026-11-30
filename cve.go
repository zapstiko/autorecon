package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// CVE enrichment
//
// Parses versioned services out of the nmap TCP scan, queries the NVD 2.0
// API for matching CVEs, and cross-references every hit against the CISA
// Known Exploited Vulnerabilities (KEV) catalog. Output goes to
// cve_report.txt, sorted worst-first with actively exploited issues on top.
// ---------------------------------------------------------------------------

const (
	nvdBaseURL     = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdMaxKeywords = 10
	nvdMaxFindings = 60
	kevURL         = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

var (
	nvdHTTP = &http.Client{Timeout: 45 * time.Second}

	nvdMu      sync.Mutex
	nvdLastReq time.Time

	kevOnce sync.Once
	kevMap  map[string]kevEntry
)

var (
	nmapServiceRe = regexp.MustCompile(`^([0-9]{1,5})/(tcp|udp)\s+open\s+(\S+)\s+(.+)$`)
	versionRe     = regexp.MustCompile(`\d+(\.\d+)+`)
	parenRe       = regexp.MustCompile(`\(.*`)
)

type kevEntry struct {
	CVE           string `json:"cveID"`
	Vendor        string `json:"vendorProject"`
	Product       string `json:"product"`
	Description   string `json:"description"`
	DateAdded     string `json:"dateAdded"`
	RansomwareUse string `json:"knownRansomwareCampaignUse"`
}

type kevFeed struct {
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type nvdMetric struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CVSSMetricV31 []nvdMetric `json:"cvssMetricV31"`
				CVSSMetricV30 []nvdMetric `json:"cvssMetricV30"`
				CVSSMetricV2  []nvdMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type cveFinding struct {
	ID          string
	Score       float64
	Vector      string
	Description string
	Service     string
	KEV         bool
	Ransomware  string
	DateAdded   string
}

// enrichCVEs is the entry point called from runScan.
func enrichCVEs(target, outDir string) {
	data, err := os.ReadFile(filepath.Join(outDir, "nmap_tcp.txt"))
	if err != nil {
		fmt.Println("[!] CVE enrichment skipped: no nmap_tcp.txt output")
		return
	}

	keywords := parseNmapServices(string(data))
	if len(keywords) == 0 {
		fmt.Println("[!] CVE enrichment skipped: no versioned services in nmap output")
		return
	}

	fmt.Printf("[*] CVE enrichment: querying NVD for %d service(s)%s\n",
		len(keywords), apikeyHint())

	var findings []cveFinding
	for _, kw := range keywords {
		findings = append(findings, nvdKeywordSearch(kw)...)
	}

	findings = dedupeFindings(findings)
	annotateKEV(findings)
	writeCVEReport(target, outDir, findings, len(keywords))
}

func apikeyHint() string {
	if os.Getenv("NVD_API_KEY") != "" {
		return ""
	}
	return " (tip: set NVD_API_KEY for 10x faster lookups)"
}

// parseNmapServices extracts deduplicated "product version" keywords from
// nmap -oN output. Services without a version fingerprint are skipped:
// keyword-only NVD queries produce far too much noise to be useful.
func parseNmapServices(content string) []string {
	seen := make(map[string]bool)
	var keywords []string

	for _, line := range strings.Split(content, "\n") {
		m := nmapServiceRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}

		product := parenRe.ReplaceAllString(m[4], "")
		product = strings.Join(strings.Fields(product), " ")
		if len(product) < 3 {
			continue
		}
		if !versionRe.MatchString(product) {
			continue
		}
		if len(product) > 120 {
			product = product[:120]
		}
		if !seen[product] {
			seen[product] = true
			keywords = append(keywords, product)
		}
		if len(keywords) >= nvdMaxKeywords {
			break
		}
	}
	return keywords
}

// nvdWait paces NVD API requests: anonymous keys allow 5 req/30s,
// keyed requests allow 50 req/30s.
func nvdWait() {
	nvdMu.Lock()
	defer nvdMu.Unlock()

	interval := 6500 * time.Millisecond
	if os.Getenv("NVD_API_KEY") != "" {
		interval = 800 * time.Millisecond
	}
	if wait := time.Until(nvdLastReq.Add(interval)); wait > 0 {
		time.Sleep(wait)
	}
	nvdLastReq = time.Now()
}

func nvdKeywordSearch(keyword string) []cveFinding {
	ver := versionRe.FindString(keyword)

	q := nvdBaseURL + "?resultsPerPage=25&keywordSearch=" + url.QueryEscape(keyword)
	req, err := http.NewRequest(http.MethodGet, q, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "autorecon/"+version)
	if key := os.Getenv("NVD_API_KEY"); key != "" {
		req.Header.Set("apiKey", key)
	}

	nvdWait()
	resp, err := nvdHTTP.Do(req)
	if err != nil {
		fmt.Printf("[!] NVD query failed for %q: %v\n", keyword, err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		fmt.Printf("[!] NVD returned HTTP %d for %q (rate limited? set NVD_API_KEY)\n", resp.StatusCode, keyword)
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil
	}

	var parsed nvdResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		fmt.Printf("[!] Failed to parse NVD response for %q: %v\n", keyword, err)
		return nil
	}

	var out []cveFinding
	for _, v := range parsed.Vulnerabilities {
		c := v.CVE

		desc := ""
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}

		// Keep only CVEs whose description actually mentions the version
		// we fingerprinted — this is what makes keyword search usable.
		if ver != "" && !strings.Contains(strings.ToLower(desc), strings.ToLower(ver)) {
			continue
		}

		score, vector := bestScore(c.Metrics.CVSSMetricV31, c.Metrics.CVSSMetricV30, c.Metrics.CVSSMetricV2)
		out = append(out, cveFinding{
			ID:          c.ID,
			Score:       score,
			Vector:      vector,
			Description: oneLine(desc, 240),
			Service:     keyword,
		})
	}
	return out
}

func bestScore(v31, v30, v2 []nvdMetric) (float64, string) {
	score, vector := 0.0, ""
	for _, set := range [][]nvdMetric{v31, v30, v2} {
		for _, m := range set {
			if m.CVSSData.BaseScore > score {
				score = m.CVSSData.BaseScore
				vector = m.CVSSData.VectorString
			}
		}
	}
	return score, vector
}

func dedupeFindings(in []cveFinding) []cveFinding {
	byID := make(map[string]cveFinding)
	var order []string

	for _, f := range in {
		if prev, ok := byID[f.ID]; ok {
			if f.Score > prev.Score {
				byID[f.ID] = f
			}
		} else {
			byID[f.ID] = f
			order = append(order, f.ID)
		}
	}

	out := make([]cveFinding, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	return out
}

// getKEVMap fetches the CISA Known Exploited Vulnerabilities catalog once
// per process and returns a map of CVE ID -> entry.
func getKEVMap() map[string]kevEntry {
	kevOnce.Do(func() {
		kevMap = make(map[string]kevEntry)

		client := &http.Client{Timeout: 90 * time.Second}
		resp, err := client.Get(kevURL)
		if err != nil {
			fmt.Printf("[!] Could not fetch CISA KEV catalog: %v (continuing without KEV tags)\n", err)
			return
		}
		defer resp.Body.Close()

		body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			return
		}

		var feed kevFeed
		if err := json.Unmarshal(body, &feed); err != nil {
			fmt.Printf("[!] Could not parse CISA KEV catalog: %v\n", err)
			return
		}

		for _, e := range feed.Vulnerabilities {
			kevMap[strings.ToUpper(e.CVE)] = e
		}
		fmt.Printf("[*] CISA KEV catalog loaded: %d known-exploited CVEs\n", len(kevMap))
	})
	return kevMap
}

func annotateKEV(findings []cveFinding) {
	kev := getKEVMap()
	if len(kev) == 0 {
		return
	}
	for i := range findings {
		if e, ok := kev[strings.ToUpper(findings[i].ID)]; ok {
			findings[i].KEV = true
			findings[i].Ransomware = e.RansomwareUse
			findings[i].DateAdded = e.DateAdded
		}
	}
}

func writeCVEReport(target, outDir string, findings []cveFinding, queries int) {
	// Drop low-value noise: keep score >= 4.0 or anything known-exploited.
	var kept []cveFinding
	for _, f := range findings {
		if f.KEV || f.Score >= 4.0 {
			kept = append(kept, f)
		}
	}

	sort.Slice(kept, func(i, j int) bool {
		if kept[i].KEV != kept[j].KEV {
			return kept[i].KEV
		}
		return kept[i].Score > kept[j].Score
	})
	if len(kept) > nvdMaxFindings {
		kept = kept[:nvdMaxFindings]
	}

	kevCount := 0
	counts := map[string]int{}

	var b strings.Builder
	b.WriteString("================================================================\n")
	b.WriteString(fmt.Sprintf(" CVE ENRICHMENT REPORT — %s\n", target))
	b.WriteString(fmt.Sprintf(" Generated: %s | NVD queries: %d\n", time.Now().Format("2006-01-02 15:04:05"), queries))
	b.WriteString("================================================================\n\n")

	if len(kept) == 0 {
		b.WriteString("No CVE matches found for the fingerprinted services.\n")
	}

	for _, f := range kept {
		sev := cvssSeverity(f.Score)
		counts[sev]++
		if f.KEV {
			kevCount++
		}

		b.WriteString(fmt.Sprintf("[%s] CVSS %.1f | %s | %s\n", sev, f.Score, f.ID, f.Service))
		if f.Vector != "" {
			b.WriteString(fmt.Sprintf("  Vector: %s\n", f.Vector))
		}
		b.WriteString(fmt.Sprintf("  %s\n", f.Description))
		if f.KEV {
			b.WriteString("  [!!] LISTED IN CISA KEV — ACTIVELY EXPLOITED IN THE WILD")
			if f.DateAdded != "" {
				b.WriteString(fmt.Sprintf(" (added %s)", f.DateAdded))
			}
			if f.Ransomware == "Known" {
				b.WriteString(" — used in ransomware campaigns")
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	b.WriteString("----------------------------------------------------------------\n")
	b.WriteString(fmt.Sprintf("Summary: %d finding(s) — CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d | Known-exploited (KEV): %d\n",
		len(kept), counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"], counts["LOW"], kevCount))

	path := filepath.Join(outDir, "cve_report.txt")
	if err := os.WriteFile(path, []byte(b.String()), 0644); err != nil {
		fmt.Printf("[-] Failed to write CVE report: %v\n", err)
		return
	}
	fmt.Printf("[+] CVE enrichment: %d finding(s) written to cve_report.txt (KEV: %d)\n", len(kept), kevCount)
}

func cvssSeverity(s float64) string {
	switch {
	case s >= 9.0:
		return "CRITICAL"
	case s >= 7.0:
		return "HIGH"
	case s >= 4.0:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
