package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseNmapServices(t *testing.T) {
	sample := `Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for example.com
PORT     STATE SERVICE  VERSION
21/tcp   open  ftp      vsftpd 3.0.3
22/tcp   open  ssh      OpenSSH 8.2p1 (protocol 2.0)
80/tcp   open  http     Apache httpd 2.4.49 ((Ubuntu))
443/tcp  open  ssl/http Apache httpd 2.4.49 ((Ubuntu))
3306/tcp open  mysql    MySQL 5.7.34
8443/tcp open  http
9999/tcp closed tcpwrapped

Service detection performed.`
	got := parseNmapServices(sample)
	want := []string{
		"vsftpd 3.0.3",
		"OpenSSH 8.2p1",
		"Apache httpd 2.4.49",
		"MySQL 5.7.34",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseNmapServices() = %#v, want %#v", got, want)
	}
}

func TestCVSSSeverity(t *testing.T) {
	cases := map[float64]string{
		9.8: "CRITICAL",
		9.0: "CRITICAL",
		7.0: "HIGH",
		6.9: "MEDIUM",
		4.0: "MEDIUM",
		3.9: "LOW",
		0.0: "LOW",
	}
	for score, want := range cases {
		if got := cvssSeverity(score); got != want {
			t.Errorf("cvssSeverity(%.1f) = %s, want %s", score, got, want)
		}
	}
}

func TestIsLikelyFalsePositive(t *testing.T) {
	if !isLikelyFalsePositive("AKIAIOSFODNN7EXAMPLE") {
		t.Error("AWS docs example key should be filtered")
	}
	if !isLikelyFalsePositive("YOUR_API_KEY_HERE") {
		t.Error("placeholder should be filtered")
	}
	if isLikelyFalsePositive("AKIAYQ7J2MZNQCD7F4DZ") {
		t.Error("realistic key should not be filtered")
	}
}

func TestIsJSURL(t *testing.T) {
	yes := []string{
		"https://x.com/app.min.js",
		"https://x.com/a.js?ver=1.2",
		"https://x.com/a.js#frag",
	}
	no := []string{
		"https://x.com/page",
		"https://x.com/json",
		"https://x.com/a.json",
	}
	for _, u := range yes {
		if !isJSURL(u) {
			t.Errorf("isJSURL(%q) = false, want true", u)
		}
	}
	for _, u := range no {
		if isJSURL(u) {
			t.Errorf("isJSURL(%q) = true, want false", u)
		}
	}
}

func TestIsDirsearchHit(t *testing.T) {
	hits := []string{
		`[22:15:04]  200    237L   721W   1203C "http://t/admin"`,
		`[22:15:04]  301    10L    16W    173C "http://t/old"`,
		`[22:15:04]  403    5L     9W     120C "http://t/panel"`,
	}
	noise := []string{
		`[22:15:04]  404    0L     0W     0C "http://t/none"`,
		`[22:15:04]  500    1L     3W     40C "http://t/broken"`,
		"[22:15:04] Error: connection refused",
		"Tasks: 1",
	}
	for _, l := range hits {
		if !isDirsearchHit(l) {
			t.Errorf("isDirsearchHit(%q) = false, want true", l)
		}
	}
	for _, l := range noise {
		if isDirsearchHit(l) {
			t.Errorf("isDirsearchHit(%q) = true, want false", l)
		}
	}
}

func TestIsNucleiFinding(t *testing.T) {
	if !isNucleiFinding(`[cve-2021-44228] [critical] [http://t] Apache Log4j2 RCE`) {
		t.Error("nuclei finding should be valid")
	}
	if isNucleiFinding(`[0:00:07]  1234 Requests done`) {
		t.Error("stats line should not be a finding")
	}
	if isNucleiFinding(`[INF] Loading templates for target`) {
		t.Error("loader noise should not be a finding")
	}
}

func TestAssetName(t *testing.T) {
	name := assetName()
	if !strings.HasPrefix(name, "autorecon-") || strings.Contains(name, " ") {
		t.Fatalf("unexpected asset name: %s", name)
	}
}
