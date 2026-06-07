# Specter — AI-Powered Web Pentesting Tool

> **LEGAL NOTICE:** Only use against systems you have **explicit written authorisation** to test.
> Unauthorised use is illegal. Designed for professional pentesting, CTF/lab environments,
> defensive security research, and education.

Specter is a modular Python CLI tool that combines automated web vulnerability scanning with
GPT-4o analysis. It runs recon, scans for common web vulnerabilities, fuzzes directories, then
feeds all results to an AI that generates an executive-level security report — and stays available
for interactive follow-up questions.

---

## Features

| Module | What it does |
|--------|-------------|
| **Recon** | HTTP header analysis, tech fingerprinting, subdomain brute-force, port scan, robots.txt |
| **Scan** | XSS, SQLi (error-based + time-based blind), Open Redirect, SSRF, IDOR |
| **Fuzz** | Directory and endpoint fuzzing with extension expansion |
| **AI Analysis** | GPT-4o per-phase analysis + consolidated executive report with risk rating |
| **Chat** | Interactive AI chat with full scan context loaded |

---

## Requirements

- Python 3.10+
- OpenAI API key (`OPENAI_API_KEY` environment variable)

---

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/specter.git
cd specter
pip install -r requirements.txt
```

Set your OpenAI API key:

```bash
# Linux / macOS
export OPENAI_API_KEY="sk-..."

# Windows PowerShell
$env:OPENAI_API_KEY = "sk-..."
```

---

## Quick Start

```bash
# Full scan with AI analysis
python main.py https://target.com

# Recon only, no AI
python main.py https://target.com --modules recon --no-ai

# Recon + vuln scan
python main.py https://target.com --modules recon scan

# Target a specific parameter
python main.py "https://target.com/search?q=test" --params q id page

# Directory fuzzing with extra extensions
python main.py https://target.com --modules fuzz --extensions .bak .old .php .zip

# Custom wordlist
python main.py https://target.com --modules fuzz --wordlist /path/to/wordlist.txt

# Save to specific directory
python main.py https://target.com --output results/my_audit

# Interactive AI chat after scan
python main.py https://target.com --chat
```

---

## Output

Each run creates a timestamped folder under `results/`:

```
results/
└── https_target.com_20260101_120000/
    ├── recon.json          # Raw recon data
    ├── recon_ai.json       # AI analysis of recon
    ├── scan.json           # Vulnerability findings
    ├── scan_ai.json        # AI vuln analysis
    ├── fuzz.json           # Discovered paths
    ├── fuzz_ai.json        # AI path risk classification
    ├── report.json         # Consolidated final report
    └── report.md           # Markdown report (ready to share)
```

---

## Architecture

```
specter/
├── main.py        - CLI entrypoint, phase orchestration
├── config.py      - Payloads, wordlists, tech signatures
├── recon.py       - Header analysis, tech fingerprint, ports, subdomains
├── scanner.py     - XSS, SQLi, redirect, SSRF, IDOR probes
├── fuzzer.py      - Directory and endpoint fuzzing
├── ai_core.py     - GPT-4o analysis per phase + interactive chat
└── reporter.py    - JSON and Markdown report generation
```

---

## CLI Reference

```
usage: specter [-h] [--modules {recon,scan,fuzz,all} [...]] [--params PARAM [...]]
               [--wordlist FILE] [--extensions EXT [...]] [--threads N]
               [--no-ai] [--chat] [--output DIR]
               target

positional arguments:
  target                Target URL (e.g. https://example.com)

options:
  --modules, -m         Modules to run: recon scan fuzz all (default: all)
  --params, -p          Extra GET parameters to test (e.g. id page user)
  --wordlist, -w        Custom wordlist file (one path per line)
  --extensions, -e      File extensions to append during fuzzing
  --threads, -t         Worker threads (default: 20)
  --no-ai               Skip AI analysis, save raw results only
  --chat                Interactive AI chat after scan completes
  --output, -o          Output directory (default: auto-generated)
```

---

## Practice Targets (authorised)

- [DVWA](https://github.com/digininja/DVWA) — local install
- [HackTheBox](https://www.hackthebox.com)
- [TryHackMe](https://tryhackme.com)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [OWASP WebGoat](https://owasp.org/www-project-webgoat/)

---

## Disclaimer

This tool is provided for **authorised security testing and educational purposes only**.
The authors are not responsible for any misuse. Always obtain written permission before
testing any system you do not own.
