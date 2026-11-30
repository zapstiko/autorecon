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

func TestNmapTCPFlags(t *testing.T) {
	root := nmapTCPFlags(true)
	if !strings.Contains(root, "-sS") || !strings.Contains(root, "-O") {
		t.Fatalf("root flags should include -sS and -O, got %q", root)
	}
	if !strings.Contains(root, "--reason") {
		t.Fatalf("root flags should include --reason, got %q", root)
	}

	nonRoot := nmapTCPFlags(false)
	if strings.Contains(nonRoot, "-sS") || strings.Contains(nonRoot, "-O") {
		t.Fatalf("non-root flags must not include -sS/-O (nmap would quit), got %q", nonRoot)
	}
	if !strings.Contains(nonRoot, "-sT") {
		t.Fatalf("non-root flags should use connect scan -sT, got %q", nonRoot)
	}
	if !strings.Contains(nonRoot, "--reason") {
		t.Fatalf("non-root flags should include --reason, got %q", nonRoot)
	}
}

func TestFlagSet(t *testing.T) {
	var cfg appConfig
	fs := buildFlagSet(&cfg)

	for _, name := range []string{"target", "list", "output", "workers", "cve", "secrets", "ai", "update", "version"} {
		if fs.Lookup(name) == nil {
			t.Errorf("flag -%s is missing", name)
		}
	}

	if err := fs.Parse([]string{"-bogus"}); err == nil || !strings.Contains(err.Error(), "-bogus") {
		t.Fatalf("expected error for unknown flag, got %v", err)
	}

	cfg2 := appConfig{}
	fs2 := buildFlagSet(&cfg2)
	if err := fs2.Parse([]string{"-target", "x.com", "-workers", "5", "-ai"}); err != nil {
		t.Fatalf("valid args failed to parse: %v", err)
	}
	if cfg2.target != "x.com" || cfg2.workers != 5 || !cfg2.ai || cfg2.secrets != true {
		t.Fatalf("parsed config wrong: %+v", cfg2)
	}
}

func clearAIEnv(t *testing.T) {
	for _, k := range []string{
		"AI_PROVIDER", "AI_MODEL",
		"ANTHROPIC_API_KEY", "CLAUDE_API_KEY",
		"OPENAI_API_KEY", "DEEPSEEK_API_KEY",
		"ZAI_API_KEY", "ZHIPU_API_KEY", "ZAI_BASE_URL",
		"GEMINI_API_KEY", "GOOGLE_API_KEY",
		"OPENROUTER_API_KEY", "GROQ_API_KEY", "OLLAMA_HOST",
	} {
		t.Setenv(k, "")
	}
}

func TestPickProvider(t *testing.T) {
	clearAIEnv(t)

	if p := pickProvider(); p != nil {
		t.Fatalf("expected no provider with no keys set, got %s", p.Name)
	}

	t.Setenv("DEEPSEEK_API_KEY", "test")
	if p := pickProvider(); p == nil || p.Name != "deepseek" {
		t.Fatalf("expected deepseek, got %v", p)
	}

	t.Setenv("ANTHROPIC_API_KEY", "test")
	if p := pickProvider(); p == nil || p.Name != "claude" {
		t.Fatalf("expected claude (higher priority), got %v", p)
	}

	t.Setenv("AI_PROVIDER", "zai")
	t.Setenv("ZAI_API_KEY", "test")
	if p := pickProvider(); p == nil || p.Name != "zai" {
		t.Fatalf("expected forced zai, got %v", p)
	}

	t.Setenv("AI_PROVIDER", "doesnotexist")
	if p := pickProvider(); p != nil {
		t.Fatalf("expected nil for unknown provider, got %v", p.Name)
	}
}

func TestAIModelOverride(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("AI_PROVIDER", "claude")
	t.Setenv("ANTHROPIC_API_KEY", "k")

	p := pickProvider()
	if p == nil {
		t.Fatal("expected claude provider")
	}
	if got := p.model(); got != "claude-sonnet-4-5" {
		t.Fatalf("default claude model = %q, want claude-sonnet-4-5", got)
	}

	t.Setenv("AI_MODEL", "claude-opus-4-1")
	if got := p.model(); got != "claude-opus-4-1" {
		t.Fatalf("AI_MODEL override = %q, want claude-opus-4-1", got)
	}
}

func TestBaseURLOverride(t *testing.T) {
	clearAIEnv(t)
	zai := providerByName("zai")
	if zai == nil {
		t.Fatal("zai provider missing")
	}
	if got := zai.baseURL(); got != "https://api.z.ai/api/paas/v4" {
		t.Fatalf("default zai base = %q", got)
	}

	t.Setenv("ZAI_BASE_URL", "https://open.bigmodel.cn/api/paas/v4/")
	if got := zai.baseURL(); got != "https://open.bigmodel.cn/api/paas/v4" {
		t.Fatalf("overridden zai base = %q", got)
	}
}

func TestOllamaNoKey(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("AI_PROVIDER", "ollama")

	p := pickProvider()
	if p == nil || p.Name != "ollama" {
		t.Fatal("expected ollama without an API key")
	}
	if k := p.apiKey(); k != "" {
		t.Fatalf("ollama should need no key, got %q", k)
	}
}
