package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const (
	defaultOutputDir = "results"
	defaultWorkers   = 3
	version          = "1.1.1"
)

type appConfig struct {
	target  string
	list    string
	output  string
	workers int
	cve     bool
	secrets bool
	ai      bool
	update  bool
	version bool
}

func buildFlagSet(cfg *appConfig) *flag.FlagSet {
	fs := flag.NewFlagSet("autorecon", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors are handled with friendly hints

	fs.StringVar(&cfg.target, "target", "", "single domain/IP to scan, or a .txt file")
	fs.StringVar(&cfg.list, "list", "", "file containing domains/IPs, one per line")
	fs.StringVar(&cfg.output, "output", defaultOutputDir, "output directory")
	fs.IntVar(&cfg.workers, "workers", defaultWorkers, "number of concurrent scans")
	fs.BoolVar(&cfg.cve, "cve", true, "CVE enrichment from NVD + CISA KEV catalog")
	fs.BoolVar(&cfg.secrets, "secrets", true, "detect exposed secrets in crawled content")
	fs.BoolVar(&cfg.ai, "ai", false, "LLM triage via Claude/ChatGPT/DeepSeek/Z.AI/Gemini/OpenRouter/Groq/Ollama (set a provider API key)")
	fs.BoolVar(&cfg.update, "update", false, "self-update to the latest GitHub release")
	fs.BoolVar(&cfg.version, "version", false, "print installed version and exit")
	return fs
}

// handleFlagError turns unknown-flag errors into actionable guidance.
// The most common cause: an old v1.x binary where -update / -ai do not
// exist yet (v1 cannot self-update — reinstall once manually).
func handleFlagError(err error) {
	if errors.Is(err, flag.ErrHelp) {
		printUsage()
		return
	}
	fmt.Printf("[-] %v\n", err)
	fmt.Printf("[i] You are running autorecon v%s — verify anytime with: autorecon -version\n", version)
	fmt.Println("[i] If this flag exists in a newer release, your installed binary is outdated.")
	fmt.Println("[i] Reinstall:  go install github.com/zapstiko/autorecon@latest")
	fmt.Println("[i] Releases:   https://github.com/zapstiko/autorecon/releases")
	fmt.Println("")
	printUsage()
	os.Exit(1)
}

func main() {
	var cfg appConfig
	fs := buildFlagSet(&cfg)

	if err := fs.Parse(os.Args[1:]); err != nil {
		handleFlagError(err)
		return
	}

	if cfg.version {
		fmt.Printf("autorecon v%s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}

	if cfg.update {
		selfUpdate()
		return
	}

	fmt.Printf("[*] autorecon v%s\n", version)

	if cfg.target == "" && cfg.list == "" {
		printUsage()
		os.Exit(1)
	}

	if cfg.target != "" && cfg.list != "" {
		fmt.Println("[-] Use either -target or -list, not both.")
		os.Exit(1)
	}

	var targets []string

	if cfg.target != "" {
		t := strings.TrimSpace(cfg.target)
		if isTxtFile(t) && fileExists(t) {
			fmt.Printf("[*] Detected file input in -target: %s\n", t)
			targets = readLines(t)
		} else {
			targets = []string{t}
		}
	}

	if cfg.list != "" {
		if !fileExists(cfg.list) {
			fmt.Printf("[-] List file not found: %s\n", cfg.list)
			os.Exit(1)
		}
		targets = readLines(cfg.list)
	}

	var cleaned []string
	seen := make(map[string]bool)

	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}

		base := getBaseTarget(t)
		if base == "" {
			continue
		}

		if isTxtFile(base) && !fileExists(base) {
			fmt.Printf("[-] Skipping suspicious target: %s\n", t)
			continue
		}

		if !seen[base] {
			seen[base] = true
			cleaned = append(cleaned, t)
		}
	}

	if len(cleaned) == 0 {
		fmt.Println("[-] No valid targets found.")
		os.Exit(1)
	}

	if err := os.MkdirAll(cfg.output, 0755); err != nil {
		fmt.Printf("[-] Failed to create output directory: %v\n", err)
		os.Exit(1)
	}

	opts := scanOptions{
		CVE:     cfg.cve,
		Secrets: cfg.secrets,
		AI:      cfg.ai,
	}

	if cfg.workers < 1 {
		cfg.workers = defaultWorkers
	}

	sem := make(chan struct{}, cfg.workers)
	var wg sync.WaitGroup

	for _, t := range cleaned {
		targetValue := strings.TrimSpace(t)
		wg.Add(1)

		go func(target string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			runScan(target, cfg.output, opts)
		}(targetValue)
	}

	wg.Wait()
	fmt.Println("[+] All scans completed.")
}

func printUsage() {
	fmt.Printf("autorecon v%s — automated recon & vulnerability scanner\n\n", version)
	fmt.Println("Usage:")
	fmt.Println("  ./autorecon -target api.example.com")
	fmt.Println("  ./autorecon -target domains.txt")
	fmt.Println("  ./autorecon -list domains.txt")
	fmt.Println("")
	fmt.Println("Flags:")
	fmt.Println("  -cve       CVE enrichment from NVD + CISA KEV (default: on)")
	fmt.Println("  -secrets   secrets detection in crawled content (default: on)")
	fmt.Println("  -ai        LLM triage, needs OPENAI_API_KEY (default: off)")
	fmt.Println("  -update    self-update to the latest GitHub release")
	fmt.Println("")
	fmt.Println("AI platforms for -ai (set any ONE key; auto-detected):")
	fmt.Println("  ANTHROPIC_API_KEY   Claude         (default: claude-sonnet-4-5)")
	fmt.Println("  OPENAI_API_KEY      ChatGPT        (default: gpt-4o-mini)")
	fmt.Println("  DEEPSEEK_API_KEY    DeepSeek       (default: deepseek-chat)")
	fmt.Println("  ZAI_API_KEY         Z.AI GLM       (default: glm-4.6)")
	fmt.Println("  GEMINI_API_KEY      Gemini         (default: gemini-2.5-flash)")
	fmt.Println("  OPENROUTER_API_KEY  OpenRouter     (default: openai/gpt-4o-mini)")
	fmt.Println("  GROQ_API_KEY        Groq           (default: llama-3.3-70b-versatile)")
	fmt.Println("  AI_PROVIDER=ollama  Local Ollama   (default: llama3.2)")
	fmt.Println("  AI_MODEL            override the model for any provider")
	fmt.Println("")
	fmt.Println("Other environment:")
	fmt.Println("  NVD_API_KEY         faster NVD CVE lookups (50 req/30s)")
	fmt.Println("")
	fmt.Println("Examples:")
	fmt.Println("  ./autorecon -target api.example.com")
	fmt.Println("  ./autorecon -target https://api.example.com/login")
	fmt.Println("  ./autorecon -target 192.168.1.10")
	fmt.Println("  ./autorecon -list domains.txt -output results -workers 5")
	fmt.Println("  ./autorecon -list domains.txt -ai")
	fmt.Println("  ./autorecon -update")
}

type scanOptions struct {
	CVE     bool
	Secrets bool
	AI      bool
}

func runScan(target, baseOutputDir string, opts scanOptions) {
	baseTarget := getBaseTarget(target)
	outDir := filepath.Join(baseOutputDir, baseTarget)

	if err := os.MkdirAll(outDir, 0755); err != nil {
		fmt.Printf("[-] Failed to create directory for %s: %v\n", target, err)
		return
	}

	url := buildURL(target)

	priv := isRoot()

	fmt.Println("[+] Scanning:", target)
	fmt.Println("[+] Output:", outDir)
	if !priv {
		fmt.Println("[i] Running without root — TCP scan uses -sT (no OS detection), UDP scan skipped")
		fmt.Println("[i] Full scan (SYN + OS fingerprint + UDP): sudo ./autorecon ...")
	}

	// ---------------------------
	// NMAP TCP (auto root/non-root)
	// ---------------------------
	run(fmt.Sprintf(
		`nmap %s -oN "%s/nmap_tcp.txt" "%s"`,
		nmapTCPFlags(priv), outDir, baseTarget,
	))

	// ---------------------------
	// NMAP UDP (root only — raw sockets required)
	// ---------------------------
	if priv {
		run(fmt.Sprintf(
			`nmap -vv --reason -Pn -T4 -sU -A --top-ports 1000 -oN "%s/nmap_udp.txt" "%s"`,
			outDir, baseTarget,
		))
	} else {
		fmt.Println("[!] Skipping UDP scan: requires root privileges")
		writeLines(filepath.Join(outDir, "nmap_udp.txt"), []string{
			"# UDP scan skipped: nmap UDP scans require root privileges.",
			"# Re-run with sudo to enable: sudo ./autorecon -target " + baseTarget,
		})
	}

	// ---------------------------
	// SSLSCAN
	// ---------------------------
	sslTarget := baseTarget
	if !strings.Contains(sslTarget, ":") {
		sslTarget = sslTarget + ":443"
	}
	run(fmt.Sprintf(
		`sslscan "%s" | tee -a "%s/sslscan.txt"`,
		sslTarget, outDir,
	))

	// ---------------------------
	// WAYBACKURLS
	// ---------------------------
	if !isIP(baseTarget) {
		run(fmt.Sprintf(
			`echo "%s" | waybackurls > "%s/wayback.txt"`,
			baseTarget, outDir,
		))
	} else {
		createEmpty(filepath.Join(outDir, "wayback.txt"))
	}

	// ---------------------------
	// KATANA
	// ---------------------------
	run(fmt.Sprintf(
		`katana -d 10 -jc -u "%s" -o "%s/katana.txt"`,
		url, outDir,
	))

	// ---------------------------
	// DIRSEARCH (live stream: payloads flash on the status line
	// as they are tried — only valid hits stay in the terminal)
	// ---------------------------
	dirsearchCmd := fmt.Sprintf(
		`dirsearch --full-url -e php,cgi,htm,html,shtm,shtml,js,txt,bak,zip,old,conf,log,pl,asp,aspx,jsp,sql,db,sqlite,mdb,tar,gz,7z,rar,json,xml,yml,yaml,ini,java,py,rb,php3,php4,php5 --random-agent --recursive -R 3 -t 20 --follow-redirects --delay=0.1 -u "%s" 2>&1`,
		url,
	)
	dirsearchHits := streamCmd(dirsearchCmd, "dirsearch", isDirsearchHit)
	writeLines(filepath.Join(outDir, "dirsearch.txt"), dirsearchHits)

	// ---------------------------
	// NUCLEI (live stream: findings stay in the terminal,
	// progress keeps overwriting the status line)
	// ---------------------------
	nucleiCmd := fmt.Sprintf(
		`nuclei -severity info,low,medium,high,critical -silent -stats -u "%s" -o "%s/nuclei.txt" 2>&1`,
		url, outDir,
	)
	streamCmd(nucleiCmd, "nuclei", isNucleiFinding)

	fmt.Println("[+] Completed:", target)
	fmt.Println("--------------------------------------------------")
}

func run(cmd string) {
	command := exec.Command("bash", "-c", cmd)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr

	if err := command.Run(); err != nil {
		fmt.Printf("[-] Command failed: %v\n", err)
	}
}

func getBaseTarget(input string) string {
	input = strings.TrimSpace(input)
	input = strings.TrimPrefix(input, "http://")
	input = strings.TrimPrefix(input, "https://")
	input = strings.Split(input, "/")[0]
	return input
}

func buildURL(target string) string {
	target = strings.TrimSpace(target)

	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return target
	}

	base := getBaseTarget(target)
	if isIP(base) {
		return "http://" + base
	}
	return "https://" + base
}

func isIP(s string) bool {
	return net.ParseIP(s) != nil
}

// isRoot reports whether the process runs with root privileges.
// On Windows there is no euid — nmap manages its own privileges there.
func isRoot() bool {
	if runtime.GOOS == "windows" {
		return true
	}
	return os.Geteuid() == 0
}

// nmapTCPFlags picks the TCP scan mode based on privileges:
// root gets SYN scan + OS fingerprinting, everyone else gets a
// connect scan that still covers every port with scripts + versions.
// --reason makes nmap report why each port landed in its state.
func nmapTCPFlags(priv bool) string {
	if priv {
		return "-sS --reason -sC -sV -T4 -p- -Pn -O"
	}
	return "-sT --reason -sC -sV -T4 -p- -Pn"
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func isTxtFile(s string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(s)), ".txt")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func createEmpty(path string) {
	f, err := os.Create(path)
	if err == nil {
		_ = f.Close()
	}
}

func readLines(file string) []string {
	f, err := os.Open(file)
	if err != nil {
		fmt.Printf("[-] Failed to open file: %v\n", err)
		return nil
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}

	if err := scanner.Err(); err != nil {
		fmt.Printf("[-] Failed reading file: %v\n", err)
	}

	return lines
}
