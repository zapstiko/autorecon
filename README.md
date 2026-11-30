# autorecon

[![CI](https://github.com/zapstiko/autorecon/actions/workflows/ci.yml/badge.svg)](https://github.com/zapstiko/autorecon/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zapstiko/autorecon)](https://github.com/zapstiko/autorecon/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A fast, concurrent reconnaissance and vulnerability scanner written in Go. Give it a domain, IP, or list of targets and it runs a full battery of recon tools in parallel — then enriches the results with CVEs, secrets detection, and optional AI triage.

## Features

- **Single target or bulk list scanning** — pass one host, a `.txt` file, or a list file
- **Concurrent scanning** with a configurable worker pool
- **Automatic target normalization** — strips schemes/paths, deduplicates, skips comments
- **Live payload stream** — watch every payload being tried on a rolling status line; only valid findings stay in the terminal
- **CVE enrichment** — fingerprints nmap services, matches them against the NVD database and the CISA Known Exploited (KEV) catalog, sorted worst-first with CVSS scores
- **Secrets detection** — downloads and scans crawled JavaScript + output files for AWS keys, API tokens, JWTs, private keys, internal endpoints
- **AI triage** — sends consolidated findings to any OpenAI-compatible LLM for an executive summary and prioritized next steps
- **Self-update** — `./autorecon -update` pulls the latest GitHub release binary automatically
- **Organized output** — one folder per target, one file per tool

## Tools Run Per Target

| Tool | Purpose | Output file |
|------|---------|-------------|
| `nmap` (TCP) | Full-port scan with service/version/OS detection + port-state reasons (`--reason`) | `nmap_tcp.txt` |
| `nmap` (UDP) | Top-1000 UDP ports with `-A` | `nmap_udp.txt` |
| `sslscan` | TLS/SSL configuration and cipher analysis | `sslscan.txt` |
| `waybackurls` | Historical URL discovery (domains only) | `wayback.txt` |
| `katana` | Depth-10 crawling with JSON output | `katana.txt` |
| `dirsearch` | Recursive directory brute force (streamed live) | `dirsearch.txt` |
| `nuclei` | Vulnerability scanning, all severities (streamed live) | `nuclei.txt` |

Plus autorecon's own analysis:

| Module | Purpose | Output file |
|--------|---------|-------------|
| CVE enrichment | NVD + CISA KEV matching from nmap fingerprints | `cve_report.txt` |
| Secrets detection | Credential/secret patterns in crawled content & JS | `secrets.txt` |
| AI triage | LLM executive summary & prioritization (optional) | `ai_triage.md` |

## Requirements

- [Go](https://go.dev/dl/) 1.21+ (only for building from source)
- [nmap](https://nmap.org/)
- [sslscan](https://github.com/rbsec/sslscan)
- [waybackurls](https://github.com/tomnomnom/waybackurls)
- [katana](https://github.com/projectdiscovery/katana)
- [dirsearch](https://github.com/maurosoria/dirsearch)
- [nuclei](https://github.com/projectdiscovery/nuclei)

Install the Go-based tools quickly:

```bash
go install github.com/tomnomnom/waybackurls@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest
```

## Installation

### Quick install (recommended — one line)

```bash
curl -sL https://raw.githubusercontent.com/zapstiko/autorecon/main/install.sh | bash
```

The installer handles everything automatically:

- Removes **stale v1.x copies** lurking in your PATH (a common cause of `flag provided but not defined: -update`)
- Downloads the latest release binary for your OS/arch — **no Go toolchain needed**, bypasses the Go module proxy cache entirely
- Picks a writable install dir (`/usr/local/bin` → `~/.local/bin` → `~/go/bin`)
- Verifies the install with `autorecon -version`

> Review the script first: [install.sh](install.sh)

### From a release

Download a prebuilt binary from the [releases page](https://github.com/zapstiko/autorecon/releases) (Linux, macOS Intel/Apple Silicon, and Windows builds are created automatically on each tag).

### With Go

```bash
go install github.com/zapstiko/autorecon@latest
```

Make sure the Go bin directory is in your `PATH`:

```bash
export PATH=$PATH:$(go env GOPATH)/bin
```

> **Why did `@latest` used to install the old v1.0.0?** Go modules treat this
> repo as a **v1 module** (the module path has no `/v2` suffix), and Go's
> `@latest` only resolves tags matching the module's major version — so the
> v2.x tags were invisible to `go install`. Releases now continue as
> **v1.x**, which makes `@latest` always resolve to the newest build.
> You can also pin any exact version:
>
> ```bash
> go install github.com/zapstiko/autorecon@v1.1.0
> ```

Verify what you're running:

```bash
autorecon -version    # e.g. autorecon v1.1.0 (darwin/arm64)
```

### From source

```bash
git clone https://github.com/zapstiko/autorecon.git
cd autorecon
make build
```

## Self-Update

Already installed? One command pulls the latest release and replaces your binary — **wherever it lives**:

```bash
autorecon -update        # user installs (~/go/bin, ~/bin, current dir, ...)
sudo autorecon -update   # only needed for system dirs like /usr/local/bin
```

How it stays safe:

- Shows exactly **which binary path** it is replacing before touching anything
- **Verifies the download** against the release size metadata — truncated/corrupt downloads are aborted
- Keeps a `.old` backup of the current binary and **rolls back automatically** if the swap fails
- **Atomic rename** (staged in the same directory), so a global install is never left half-replaced
- System-owned location without write permission? It prints the exact `sudo` command to run instead of failing silently

## Privileges

autorecon adapts to the privileges it runs with:

| Mode | TCP scan | UDP scan | OS detection |
|------|----------|----------|--------------|
| `./autorecon ...` (normal user) | connect scan `-sT`, full port range + scripts + versions | skipped (noted in `nmap_udp.txt`) | off |
| `sudo ./autorecon ...` | SYN scan `-sT`→`-sS` + OS fingerprint `-O` | top-1000 UDP with `-A` | on |

No flags needed — it detects automatically. Run with sudo only when you want the extra depth.

## Usage

```
autorecon -target api.example.com
autorecon -target domains.txt
autorecon -list domains.txt
autorecon -update
```

### Examples

```bash
# Scan a single domain
./autorecon -target api.example.com

# Scan a URL (scheme and path are stripped automatically)
./autorecon -target https://api.example.com/login

# Scan an IP
./autorecon -target 192.168.1.10

# Scan every target in a file with 5 workers
./autorecon -list domains.txt -output results -workers 5

# Full pipeline with AI triage at the end
./autorecon -list domains.txt -ai

# Skip the slower add-ons
./autorecon -target api.example.com -cve=false -secrets=false
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-target` | — | Single domain/IP to scan, or a `.txt` file of targets |
| `-list` | — | File containing domains/IPs, one per line |
| `-output` | `results` | Output directory |
| `-workers` | `3` | Number of concurrent scans |
| `-cve` | `true` | CVE enrichment from NVD + CISA KEV |
| `-secrets` | `true` | Secrets detection in crawled content |
| `-ai` | `false` | LLM triage (Claude / ChatGPT / DeepSeek / Z.AI / Gemini / OpenRouter / Groq / Ollama) |
| `-update` | — | Self-update to the latest GitHub release |
| `-version` | — | Print installed version and exit |

List files support blank lines and `#` comments. Duplicate targets are deduplicated automatically.

### AI Platforms

`-ai` works with any of these platforms — set **one** API key and it's auto-detected. If several are set, priority follows the table order. Force a specific one with `AI_PROVIDER=<name>`.

| Platform | Environment key | Default model | Kind |
|----------|-----------------|---------------|------|
| **Anthropic Claude** | `ANTHROPIC_API_KEY` (or `CLAUDE_API_KEY`) | `claude-sonnet-4-5` | native Messages API |
| **ChatGPT (OpenAI)** | `OPENAI_API_KEY` | `gpt-4o-mini` | OpenAI-compatible |
| **DeepSeek** | `DEEPSEEK_API_KEY` | `deepseek-chat` | OpenAI-compatible |
| **Z.AI (GLM)** | `ZAI_API_KEY` (or `ZHIPU_API_KEY`) | `glm-4.6` | OpenAI-compatible |
| **Google Gemini** | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) | `gemini-2.5-flash` | native generateContent API |
| **OpenRouter** | `OPENROUTER_API_KEY` | `openai/gpt-4o-mini` | OpenAI-compatible |
| **Groq** | `GROQ_API_KEY` | `llama-3.3-70b-versatile` | OpenAI-compatible |
| **Ollama (local)** | `AI_PROVIDER=ollama` | `llama3.2` | OpenAI-compatible, no key |

Global overrides:

- `AI_MODEL` — use a different model on **any** platform (e.g. `AI_MODEL=claude-opus-4-1`)
- `<PROVIDER>_BASE_URL` — point a provider at another endpoint (e.g. `ZAI_BASE_URL=https://open.bigmodel.cn/api/paas/v4` for mainland Zhipu, or `OPENAI_BASE_URL` for Azure-compatible gateways)

Other variables:

| Variable | Used by | Description |
|----------|---------|-------------|
| `NVD_API_KEY` | CVE enrichment | 10x faster NVD lookups (50 req/30s vs 5) — free from [NVD](https://nvd.nist.gov/developers/request-an-api-key) |

Examples with different platforms:

```bash
# Claude (Anthropic)
export ANTHROPIC_API_KEY=sk-ant-...
./autorecon -target api.example.com -ai

# Z.AI GLM
export ZAI_API_KEY=...
./autorecon -target api.example.com -ai

# DeepSeek
export DEEPSEEK_API_KEY=...
./autorecon -target api.example.com -ai

# Gemini with a specific model
export GEMINI_API_KEY=...
AI_MODEL=gemini-2.5-pro ./autorecon -target api.example.com -ai

# Fully local & private with Ollama
AI_PROVIDER=ollama AI_MODEL=llama3.2 ./autorecon -target api.example.com -ai
```

## Live Payload Stream

While dirsearch and nuclei run, autorecon streams their output through a filter:

- A **rolling status line** (dim yellow) continuously shows the payload/path being tried right now — `[dirsearch] /admin.php (404)` — overwriting itself so the terminal never floods
- **Only valid findings** (HTTP 200/3xx/401/403, nuclei detections) are printed permanently in green
- The same filtered results are what get written to `dirsearch.txt`

```
[+] [dirsearch] [22:15:04]  200    237L   721W   1203C "http://target/admin"
[dirsearch] /backup.zip (404)
[+] [nuclei] [cve-2021-44228] [critical] [http://target] Apache Log4j2 RCE
```

## CVE Enrichment & KEV

autorecon parses versioned services from the nmap output (e.g. `Apache httpd 2.4.49`), queries the [NVD 2.0 API](https://nvd.nist.gov/developers/vulnerabilities), filters matches to CVEs whose description references the exact version, scores them via CVSS, and cross-checks every hit against the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Known-exploited issues are surfaced first and flagged:

```
[CRITICAL] CVSS 9.8 | CVE-2021-41773 | Apache httpd 2.4.49
  Path traversal vulnerability in Apache HTTP Server 2.4.49...
  [!!] LISTED IN CISA KEV — ACTIVELY EXPLOITED IN THE WILD (added 2021-10-08) — used in ransomware campaigns
```

## Secrets Detection

autorecon scans `wayback.txt`, `katana.txt`, `dirsearch.txt`, and downloads up to 50 first-party JavaScript files, matching 27 credential patterns: AWS keys, GitHub/Slack/Stripe/Twilio/SendGrid tokens, JWTs, private key blocks, internal endpoints, and more. Obvious placeholders (`example`, `changeme`, `your-api-key`) are filtered automatically.

## Output Structure

```
results/
└── api.example.com/
    ├── nmap_tcp.txt
    ├── nmap_udp.txt
    ├── sslscan.txt
    ├── wayback.txt
    ├── katana.txt
    ├── dirsearch.txt      # valid hits only
    ├── nuclei.txt
    ├── cve_report.txt     # NVD + CISA KEV, sorted worst-first
    ├── secrets.txt        # credential patterns, sorted by severity
    └── ai_triage.md       # LLM summary — Claude/ChatGPT/DeepSeek/Z.AI/Gemini/... (with -ai)
```

## License

This project is licensed under the [MIT License](LICENSE).

## Disclaimer

This tool is intended for **authorized security testing only**. Only scan systems you own or have explicit written permission to test. Unauthorized scanning of systems you do not own is illegal. The author assumes no liability for misuse.
