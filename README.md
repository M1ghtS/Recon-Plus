# Advanced Recon / Discovery Helper

A fast, modular recon runner for domains and IPs. It orchestrates common discovery tools (whois, dig, nmap, http headers, subdomain enum, screenshots, etc.), runs them in parallel with timeouts, and generates both an HTML report and a JSON summary.

Key highlights:
- Safe subprocess usage (no shell interpolation)
- Structured Task abstraction with status/metrics
- Auto-detects tool availability and gracefully skips missing ones
- Parallel execution with configurable workers and per-task timeouts
- Domain/IP validation and optional service reachability probes
- Rich logging to file and console; JSON and HTML reporting
- Pluggable tasks; filter with --only/--exclude; enumerate with --list

---

## Requirements

- Python: 3.8+
- OS: Linux (Kali/Ubuntu), macOS, Windows (limited; traceroute falls back to `tracert`)
- Tools (install what you need; missing tools are skipped):
  - whois, dig (dnsutils), nslookup
  - nmap, curl, sslscan, whatweb, traceroute (or tracert on Windows)
  - sublist3r, dnsrecon, theHarvester, amass
  - gowitness, assetfinder
  - Optional: colorama (for colored console output)

> Note: Some tools might not be preinstalled on Kali; see install steps below.

---

## Install (Kali Linux)

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv \
  whois dnsutils nmap curl sslscan whatweb traceroute \
  sublist3r dnsrecon theharvester amass gowitness assetfinder \
  python3-colorama
```

If any tool is missing from apt:
- assetfinder (Go):  
  ```bash
  sudo apt install -y golang
  go install github.com/tomnomnom/assetfinder@latest
  ```
- gowitness (Go):  
  ```bash
  sudo apt install -y golang
  go install github.com/sensepost/gowitness@latest
  ```
- Add Go bin to PATH:
  ```bash
  echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.bashrc && source ~/.bashrc
  ```

Verify availability:
```bash
for t in whois dig nslookup nmap curl sslscan whatweb traceroute sublist3r dnsrecon theHarvester amass gowitness assetfinder; do
  command -v "$t" >/dev/null || echo "missing: $t"
done
```

---

## Install (Other Linux/macOS)

- Python 3.8+ with `pip install colorama` (optional).
- Install the CLI tools using your package manager (brew/apt/yum/pacman).
- For Go-based tools (assetfinder, gowitness), use `go install ...@latest` and add `~/go/bin` to your PATH.

---

## Getting Started

1) Save the script as `advanced_recon.py` in your working directory.

2) Make it executable (optional):
```bash
chmod +x ./advanced_recon.py
```

3) Run:
```bash
# Basic
python3 advanced_recon.py -t example.com
# or
./advanced_recon.py -t example.com
```

---

## Common Flags

- `-t, --target`         Domain or IP to recon (prompted if absent)
- `--deep`               Enable extended/aggressive modules (amass, dnsrecon, theHarvester, assetfinder, nmap -Pn/-sV, gowitness, etc.)
- `--tech`               Enable technology detection (WhatWeb)
- `--ssl`                Enable SSL scan (sslscan)
- `--trace`              Enable traceroute
- `--no-reachability`    Skip port 80/443 probes; schedule HTTP(S)/SSL tasks regardless
- `--only`               Comma-separated exact task names to include
- `--exclude`            Comma-separated exact task names to exclude
- `--workers`            Max concurrent workers (default 6)
- `--timeout`            Per-task timeout seconds (default 180)
- `--json`               Emit machine-readable `tasks.json`
- `--no-html`            Do not generate HTML report
- `--list`               List all potential tasks and exit
- `-v, --verbose`        Verbose logging

---

## Examples

- Deep run with JSON report:
```bash
./advanced_recon.py -t example.com --deep --json
```

- Force HTTPS-related tasks even if 443 isn’t reachable:
```bash
./advanced_recon.py -t example.com --no-reachability
```

- Only run a few modules:
```bash
./advanced_recon.py -t example.com --only "WHOIS,DNS dig ANY,Fast nmap top ports"
```

- Exclude noisy/slow modules:
```bash
./advanced_recon.py -t example.com --exclude "Traceroute,SSL Scan"
```

- Increase timeout and concurrency:
```bash
./advanced_recon.py -t example.com --timeout 300 --workers 10 -v
```

- Enumerate task names (for use with --only/--exclude):
```bash
./advanced_recon.py --list
```

---

## Outputs

All results are saved under:
```
recon-results/<target>_<timestamp>/
```

- `report.html`  Consolidated, dark-themed HTML report
- `tasks.json`   Machine-readable summary (only with `--json`)
- `recon.log`    Log file with OK/FAIL/SKIP and timings
- Per-task outputs e.g.:
  - `whois.txt`, `dig_any.txt`, `dns_ns.txt`, `nmap_fast.txt`
  - `headers_http.txt`, `headers_https.txt`, `sslscan.txt`
  - Tool-specific outputs and logs

---

## Modules (Exact Task Names + Conditions)

Use these exact names with `--only`/`--exclude`:

- WHOIS
- DNS dig ANY
- DNS NS
- DNS MX
- DNS TXT
- NSLOOKUP
- Reverse DNS (PTR)  — runs only for IP targets
- Fast nmap top ports
- Full nmap (top 1000)  — requires `--deep`
- Service version scan  — requires `--deep`
- Traceroute  — requires `--trace` or `--deep`; needs traceroute/tracert
- HTTP Headers  — scheduled if port 80 probe succeeds, or `--no-reachability`
- HTTPS Headers — scheduled if port 443 probe succeeds, or `--no-reachability`
- SSL Scan     — requires `--ssl` or `--deep` AND HTTPS reachable unless `--no-reachability`
- WhatWeb      — requires `--tech` or `--deep`
- sublist3r    — direct-output tool
- dnsrecon     — requires `--deep`
- theHarvester — requires `--deep`
- Assetfinder  — requires `--deep`
- Amass enum   — requires `--deep`
- gowitness (http)  — requires `--deep` (direct-output)
- gowitness (https) — requires `--deep` and HTTPS reachable unless `--no-reachability` (direct-output)
- whois - IP net range — IP targets only and `--deep`
- dig SOA
- dig A
- dig AAAA

---

## Why Tasks May Be SKIPPED

- Missing tools: If a required binary isn’t on PATH, it’s skipped with “Missing tools: …”.
- Condition false:
  - Feature not enabled (e.g., `--deep`, `--ssl`, `--tech`, `--trace`).
  - Reachability gating: HTTP/HTTPS/SSL tasks only run if a quick TCP probe to 80/443 succeeds, unless `--no-reachability` is set.
  - Target type: IP-only tasks (Reverse DNS, IP whois range) won’t run for domain targets.

Inspect reasons:
- Check the “Note” column in `report.html`.
- Or grep the log:
  ```bash
  grep "\[SKIP\]" recon-results/*/recon.log
  ```
- If you ran with `--json`:
  ```bash
  jq '.tasks[] | select(.status=="SKIPPED") | {name, skipped_reason}' recon-results/*/tasks.json
  ```

---

## Troubleshooting

- “Many tasks skipped”:
  - Install missing tools (see Requirements).
  - Run with `--deep --tech --ssl --trace --no-reachability`.
  - Verify PATH for Go-installed tools (`echo $PATH`, ensure `~/go/bin`).
- “Report not generated”:
  - Ensure you didn’t pass `--no-html`.
  - Check `recon.log` for errors.
- “Permission issues”:
  - Most scans are unprivileged. For privileged nmap techniques (not used by default), use `sudo`.
- “Slow/timeout”:
  - Increase `--timeout` or reduce `--workers` if you hit rate limits or slow networks.

---

## Development

- Add new tasks in `build_tasks(...)` by appending a `Task`:
  - `name`: Unique task label (used in `--only/--exclude`)
  - `argv`: Command and arguments as a list
  - `outfile`: Where output/logs go
  - `required_tools`: Binaries to check on PATH
  - `condition`: Boolean to decide if it should run
  - `direct_output`: Set True if the tool writes its own files (we append logs)

- The scheduler handles:
  - Timeouts
  - Result persistence
  - Status accounting (OK/FAIL/SKIPPED)
  - HTML/JSON reporting

---

## Ethics and Legal

Only run against systems you own or are explicitly authorized to test. Many tasks perform active scanning. Be mindful of rate limits, terms of service, and legal constraints in your jurisdiction.

---

## License

Add your preferred license here (e.g., MIT).

---
