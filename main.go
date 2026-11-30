package main

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

const (
	defaultOutputDir = "results"
	defaultWorkers   = 3
)

func main() {
	target := flag.String("target", "", "single domain/IP to scan, or a .txt file")
	list := flag.String("list", "", "file containing domains/IPs, one per line")
	outputDir := flag.String("output", defaultOutputDir, "output directory")
	workers := flag.Int("workers", defaultWorkers, "number of concurrent scans")
	flag.Parse()

	if *target == "" && *list == "" {
		printUsage()
		os.Exit(1)
	}

	if *target != "" && *list != "" {
		fmt.Println("[-] Use either -target or -list, not both.")
		os.Exit(1)
	}

	var targets []string

	if *target != "" {
		t := strings.TrimSpace(*target)
		if isTxtFile(t) && fileExists(t) {
			fmt.Printf("[*] Detected file input in -target: %s\n", t)
			targets = readLines(t)
		} else {
			targets = []string{t}
		}
	}

	if *list != "" {
		if !fileExists(*list) {
			fmt.Printf("[-] List file not found: %s\n", *list)
			os.Exit(1)
		}
		targets = readLines(*list)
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

	if err := os.MkdirAll(*outputDir, 0755); err != nil {
		fmt.Printf("[-] Failed to create output directory: %v\n", err)
		os.Exit(1)
	}

	sem := make(chan struct{}, *workers)
	var wg sync.WaitGroup

	for _, t := range cleaned {
		targetValue := strings.TrimSpace(t)
		wg.Add(1)

		go func(target string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			runScan(target, *outputDir)
		}(targetValue)
	}

	wg.Wait()
	fmt.Println("[+] All scans completed.")
}

func printUsage() {
	fmt.Println("Usage:")
	fmt.Println("  ./scanner -target api.example.com")
	fmt.Println("  ./scanner -target domains.txt")
	fmt.Println("  ./scanner -list domains.txt")
	fmt.Println("")
	fmt.Println("Examples:")
	fmt.Println("  ./scanner -target api.example.com")
	fmt.Println("  ./scanner -target https://api.example.com/login")
	fmt.Println("  ./scanner -target 192.168.1.10")
	fmt.Println("  ./scanner -list domains.txt")
	fmt.Println("  ./scanner -list domains.txt -output results -workers 5")
}

func runScan(target, baseOutputDir string) {
	baseTarget := getBaseTarget(target)
	outDir := filepath.Join(baseOutputDir, baseTarget)

	if err := os.MkdirAll(outDir, 0755); err != nil {
		fmt.Printf("[-] Failed to create directory for %s: %v\n", target, err)
		return
	}

	url := buildURL(target)

	fmt.Println("[+] Scanning:", target)
	fmt.Println("[+] Output:", outDir)

	// ---------------------------
	// NMAP TCP
	// ---------------------------
	run(fmt.Sprintf(
		`nmap -sC -sV -T4 -p- -Pn -O -oN "%s/nmap_tcp.txt" "%s"`,
		outDir, baseTarget,
	))

	// ---------------------------
	// NMAP UDP
	// ---------------------------
	run(fmt.Sprintf(
		`nmap -vv --reason -Pn -T4 -sU -A --top-ports 1000 -oN "%s/nmap_udp.txt" "%s"`,
		outDir, baseTarget,
	))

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
	// DIRSEARCH
	// ---------------------------
	run(fmt.Sprintf(
		`dirsearch --full-url -e php,cgi,htm,html,shtm,shtml,js,txt,bak,zip,old,conf,log,pl,asp,aspx,jsp,sql,db,sqlite,mdb,tar,gz,7z,rar,json,xml,yml,yaml,ini,java,py,rb,php3,php4,php5 --random-agent --recursive -R 3 -t 20 --exclude-status=404 --follow-redirects --delay=0.1 -u "%s" -i 200 -o "%s/dirsearch.txt"`,
		url, outDir,
	))

	// ---------------------------
	// NUCLEI ONLY ON TARGET
	// ---------------------------
	run(fmt.Sprintf(
		`nuclei -severity info,low,medium,high,critical -silent -u "%s" -o "%s/nuclei.txt"`,
		url, outDir,
	))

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
