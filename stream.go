package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

// ---------------------------------------------------------------------------
// Live streaming runner
//
// Wraps long-running tools so the terminal shows which payload / path is
// being tried right now on a single self-overwriting status line. Only
// lines the validator accepts (valid findings) are printed permanently,
// so terminal noise never accumulates.
// ---------------------------------------------------------------------------

var termMu sync.Mutex

const (
	ansiReset  = "\033[0m"
	ansiDim    = "\033[2m"
	ansiGreen  = "\033[32m"
	ansiCyan   = "\033[36m"
	ansiYellow = "\033[33m"
)

func clearStatusLine() {
	fmt.Print("\r\033[K")
}

func clipLine(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// streamCmd runs cmdStr and streams its combined output. Lines accepted by
// isValid are printed permanently (and returned); everything else only
// updates the rolling status line.
func streamCmd(cmdStr, tag string, isValid func(string) bool) []string {
	cmd := exec.Command("bash", "-c", cmdStr)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Printf("[-] %s: failed to create pipe: %v\n", tag, err)
		return nil
	}
	if err := cmd.Start(); err != nil {
		fmt.Printf("[-] %s failed to start: %v\n", tag, err)
		return nil
	}

	var valid []string

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if isValid(line) {
			valid = append(valid, line)
			termMu.Lock()
			clearStatusLine()
			fmt.Printf("%s[+]%s %s[%s]%s %s\n", ansiGreen, ansiReset, ansiCyan, tag, ansiReset, line)
			termMu.Unlock()
		} else {
			termMu.Lock()
			clearStatusLine()
			fmt.Printf("%s[%s]%s %s%s%s", ansiYellow, tag, ansiReset, ansiDim, clipLine(line, 110), ansiReset)
			termMu.Unlock()
		}
	}

	termMu.Lock()
	clearStatusLine()
	termMu.Unlock()

	_ = cmd.Wait()
	return valid
}

func writeLines(path string, lines []string) {
	var content string
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		fmt.Printf("[-] Failed to write %s: %v\n", path, err)
	}
}

// ---------------------------------------------------------------------------
// Validators: decide which streamed lines are "valid" findings
// ---------------------------------------------------------------------------

var (
	dirsearchLineRe = regexp.MustCompile(`^\[\d{2}:\d{2}:\d{2}\]\s+(\d{3})\s`)
	nucleiFindingRe = regexp.MustCompile(`^\[[^\]]+\]\s+\[(info|low|medium|high|critical)\]\s+`)
	nucleiStatsRe   = regexp.MustCompile(`^\[\d+:\d+:\d+\]`)
)

// dirsearchValidCodes are the response codes worth keeping; everything
// else (404s, 5xx noise) only flashes on the status line while tried.
var dirsearchValidCodes = map[string]bool{
	"200": true, "201": true, "204": true,
	"301": true, "302": true, "303": true, "304": true, "307": true, "308": true,
	"401": true, "403": true,
}

func isDirsearchHit(line string) bool {
	m := dirsearchLineRe.FindStringSubmatch(line)
	return m != nil && dirsearchValidCodes[m[1]]
}

func isNucleiFinding(line string) bool {
	if nucleiStatsRe.MatchString(line) {
		return false // stats/progress lines only update the status line
	}
	return nucleiFindingRe.MatchString(line)
}
