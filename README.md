# autorecon

[![CI](https://github.com/zapstiko/autorecon/actions/workflows/ci.yml/badge.svg)](https://github.com/zapstiko/autorecon/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zapstiko/autorecon)](https://github.com/zapstiko/autorecon/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A fast, concurrent reconnaissance scanner written in Go. Give it a domain, IP, or list of targets and it runs a full battery of recon tools in parallel, organizing every result into a clean per-target output directory.

## Features

- **Single target or bulk list scanning** — pass one host, a `.txt` file, or a list file
- **Concurrent scanning** with a configurable worker pool
- **Automatic target normalization** — strips `http://`/`https://`, paths, duplicates, and comments
- **Smart protocol selection** — IPs default to `http://`, domains to `https://`
- **Organized output** — one folder per target, one file per tool

## Tools Run Per Target

| Tool | Purpose | Output file |
|------|---------|-------------|
| `nmap` (TCP) | Full-port scan with service/version/OS detection | `nmap_tcp.txt` |
| `nmap` (UDP) | Top-1000 UDP ports with ` -A ` | `nmap_udp.txt` |
| `sslscan` | TLS/SSL configuration and cipher analysis | `sslscan.txt` |
| `waybackurls` | Historical URL discovery (domains only) | `wayback.txt` |
| `katana` | Depth-10 crawling with JSON output | `katana.txt` |
| `dirsearch` | Recursive directory/file brute force | `dirsearch.txt` |
| `nuclei` | Vulnerability scanning (all severities) | `nuclei.txt` |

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

### From a release

Download a prebuilt binary from the [releases page](https://github.com/zapstiko/autorecon/releases) (Linux, macOS, and Windows builds are created automatically on each tag).

### With Go

```bash
go install github.com/zapstiko/autorecon@latest
```

### From source

```bash
git clone https://github.com/zapstiko/autorecon.git
cd autorecon
make build
```

## Usage

```
autorecon -target api.example.com
autorecon -target domains.txt
autorecon -list domains.txt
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
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-target` | — | Single domain/IP to scan, or a `.txt` file of targets |
| `-list` | — | File containing domains/IPs, one per line |
| `-output` | `results` | Output directory |
| `-workers` | `3` | Number of concurrent scans |

List files support blank lines and `#` comments. Duplicate targets are deduplicated automatically.

## Output Structure

```
results/
└── api.example.com/
    ├── nmap_tcp.txt
    ├── nmap_udp.txt
    ├── sslscan.txt
    ├── wayback.txt
    ├── katana.txt
    ├── dirsearch.txt
    └── nuclei.txt
```

## License

This project is licensed under the [MIT License](LICENSE).

## Disclaimer

This tool is intended for **authorized security testing only**. Only scan systems you own or have explicit written permission to test. Unauthorized scanning of systems you do not own is illegal. The author assumes no liability for misuse.
