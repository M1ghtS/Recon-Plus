#!/usr/bin/env python3
"""
Advanced Recon / Discovery Helper

Key Improvements over original:
- Safer subprocess usage (shell=False; no direct interpolation / reduced injection risk)
- Structured Task abstraction with status tracking & JSON / HTML reporting
- Automatic tool availability detection + graceful skips
- Parallel execution with configurable worker count & per-task timeouts
- Domain/IP validation & early feedback
- Optional reachability probing (HTTP/HTTPS) before scheduling related tasks
- Modular task registration (easy to extend)
- Rich logging to file + console with levels
- Summary + machine-readable JSON metadata
- Supports --only / --exclude filters & --list to enumerate modules
- Optional colored output (if colorama installed)
- Optional JSON output (--json) & ability to turn off HTML generation (--no-html)
- Handles tools that self-manage output files (e.g., sublist3r) vs. captured output
- Adds additional common recon steps (passive DNS, reverse lookup, MX, TXT, ASN, etc.) when tools available

Fixes and cleanups:
- --list now works without requiring a target and lists all potential modules
- Safer and clearer logging; minor refactors and type hints
- Progress output is thread-safe; minor formatting cleanups
- More robust traceroute handling on Windows (falls back to tracert)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import logging
import os
import re
import shutil
import socket
import sys
import threading
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

# Optional color support
try:
    from colorama import Fore, Style, init as colorama_init

    colorama_init()
    COLOR_ENABLED = True
except ImportError:
    COLOR_ENABLED = False

LOCK = threading.Lock()

BANNER = r"""
   ____             _       _      _     _
  / __ \ ___   ___| | __ _| |_ __| |__ (_)_ __   ___
 / / _` / __| / __| |/ _` | __/ _` '_ \| | '_ \ / _ \
| | (_| \__ \| (__| | (_| | || (_| | | | | | | |  __/
 \ \__,_|___/ \___|_|\__,_|\__\__,_| |_|_| |_| \___|
  \____/
"""

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$")
IP_RE = re.compile(r"^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$")

DEFAULT_TIMEOUT = 180  # seconds


# ------------------ Task Abstraction ------------------ #
@dataclass
class Task:
    name: str
    argv: List[str]
    outfile: Optional[Path]
    timeout: int = DEFAULT_TIMEOUT
    direct_output: bool = False  # Tool manages its own output file
    required_tools: List[str] = field(default_factory=list)
    condition: bool = True  # Additional dynamic condition
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    status: str = "PENDING"  # PENDING | RUNNING | OK | FAIL | SKIPPED
    error: Optional[str] = None
    skipped_reason: Optional[str] = None

    def duration(self) -> Optional[float]:
        if self.start_time is not None and self.end_time is not None:
            return self.end_time - self.start_time
        return None

    def to_dict(self) -> Dict:
        d = asdict(self)
        d["duration"] = self.duration()
        # Ensure JSON-serializable
        d["outfile"] = str(self.outfile) if self.outfile else None
        return d


# ------------------ Utility Functions ------------------ #
def color(text: str, c: str) -> str:
    if not COLOR_ENABLED:
        return text
    return getattr(Fore, c.upper(), "") + text + Style.RESET_ALL


def validate_target(target: str) -> bool:
    return bool(DOMAIN_RE.match(target) or IP_RE.match(target))


def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def probe_port(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def http_reachable(host: str) -> bool:
    return probe_port(host, 80)


def https_reachable(host: str) -> bool:
    return probe_port(host, 443)


def safe_write(path: Path, content: str) -> None:
    with open(path, "w", encoding="utf-8", errors="replace") as f:
        f.write(content)


# ------------------ Task Execution ------------------ #
def run_task(task: Task, log: logging.Logger) -> None:
    if not task.condition:
        task.status = "SKIPPED"
        task.skipped_reason = "Condition false"
        return

    missing = [t for t in task.required_tools if not tool_exists(t)]
    if missing:
        task.status = "SKIPPED"
        task.skipped_reason = f"Missing tools: {', '.join(missing)}"
        return

    task.start_time = time.time()
    task.status = "RUNNING"
    log.debug("Starting task %s: %s", task.name, " ".join(task.argv))

    try:
        import subprocess

        proc = subprocess.run(
            task.argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=task.timeout,
        )

        if task.direct_output:
            # For tools that manage their own outputs, still capture minimal logs
            if task.outfile:
                with open(task.outfile, "a", encoding="utf-8", errors="replace") as f:
                    if proc.stdout:
                        f.write("\n# STDOUT LOG\n")
                        f.write(proc.stdout)
                    if proc.stderr:
                        f.write("\n# STDERR LOG\n")
                        f.write(proc.stderr)
        else:
            combined = ""
            if proc.stdout:
                combined += proc.stdout
            if proc.stderr:
                if combined:
                    combined += "\n"
                combined += "# STDERR\n" + proc.stderr
            if task.outfile:
                safe_write(task.outfile, combined if combined else "(no output)")

        if proc.returncode != 0:
            task.status = "FAIL"
            task.error = f"Return code {proc.returncode}"
        else:
            task.status = "OK"
    except Exception as e:
        task.status = "FAIL"
        task.error = repr(e)
    finally:
        task.end_time = time.time()
        dur = task.duration()
        if task.status == "OK":
            log.info("[OK] %s (%ss)", task.name, f"{dur:.1f}" if dur is not None else "?")
        elif task.status == "SKIPPED":
            log.info("[SKIP] %s -> %s", task.name, task.skipped_reason or "")
        else:
            log.warning("[FAIL] %s: %s", task.name, task.error or "unknown error")


# ------------------ Reporting ------------------ #
def generate_html_report(output_dir: Path, tasks: List[Task], target: str) -> Path:
    report_path = output_dir / "report.html"
    css = """
    body { font-family: Arial, sans-serif; margin: 1.2rem; background:#121212; color:#e0e0e0; }
    pre { background:#1e1e1e; padding:0.75rem; border:1px solid #333; overflow-x:auto; white-space:pre-wrap; }
    h1,h2,h3 { color:#66d9ef; }
    .ok { color:#8ec07c; }
    .fail { color:#fb4934; }
    .skipped { color:#fabd2f; }
    table { border-collapse: collapse; width:100%; margin-bottom:1.5rem; }
    th, td { border:1px solid #333; padding:0.4rem 0.6rem; font-size:0.9rem; text-align:left; }
    th { background:#222; }
    a { color:#83a598; text-decoration:none; }
    a:hover { text-decoration:underline; }
    """
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("<html><head><meta charset='utf-8'><title>Recon Report</title>")
        f.write(f"<style>{css}</style></head><body>")
        f.write(f"<h1>Recon Report: {target}</h1>")
        f.write(f"<p>Generated: {datetime.utcnow().isoformat()}Z</p>")
        f.write("<h2>Task Summary</h2><table><tr><th>Task</th><th>Status</th><th>Duration (s)</th><th>Output</th><th>Note</th></tr>")
        for t in tasks:
            status_class = {"OK": "ok", "FAIL": "fail", "SKIPPED": "skipped"}.get(t.status, "")
            out_link = f"<a href='{t.outfile.name}'>file</a>" if t.outfile and t.outfile.exists() else ""
            note = t.error or t.skipped_reason or ""
            dur = f"{t.duration():.1f}" if t.duration() is not None else ""
            f.write(
                f"<tr><td>{t.name}</td><td class='{status_class}'>{t.status}</td><td>{dur}</td><td>{out_link}</td><td>{note}</td></tr>"
            )
        f.write("</table>")

        f.write("<h2>Outputs</h2>")
        for t in tasks:
            if t.outfile and t.outfile.exists():
                f.write(f"<h3 id='{t.outfile.name}'>{t.outfile.name}</h3><pre>")
                try:
                    with open(t.outfile, encoding="utf-8", errors="replace") as of:
                        content = (
                            of.read()
                            .replace("&", "&amp;")
                            .replace("<", "&lt;")
                            .replace(">", "&gt;")
                        )
                        f.write(content)
                except Exception as e:
                    f.write(f"[Error reading file: {e}]")
                f.write("</pre>")
        f.write("</body></html>")
    return report_path


# ------------------ Task Registration ------------------ #
def _traceroute_cmd() -> Optional[List[str]]:
    if tool_exists("traceroute"):
        return ["traceroute"]
    if os.name == "nt" and tool_exists("tracert"):
        return ["tracert"]
    return None


def build_tasks(target: str, outdir: Path, opts: argparse.Namespace) -> List[Task]:
    tasks: List[Task] = []

    # Always tasks
    tasks.append(Task("WHOIS", ["whois", target], outdir / "whois.txt", required_tools=["whois"]))
    tasks.append(
        Task(
            "DNS dig ANY",
            ["dig", target, "ANY", "+noall", "+answer"],
            outdir / "dig_any.txt",
            required_tools=["dig"],
        )
    )
    tasks.append(Task("DNS NS", ["dig", target, "NS", "+short"], outdir / "dns_ns.txt", required_tools=["dig"]))
    tasks.append(Task("DNS MX", ["dig", target, "MX", "+short"], outdir / "dns_mx.txt", required_tools=["dig"]))
    tasks.append(Task("DNS TXT", ["dig", target, "TXT", "+short"], outdir / "dns_txt.txt", required_tools=["dig"]))
    tasks.append(Task("NSLOOKUP", ["nslookup", target], outdir / "nslookup.txt", required_tools=["nslookup"]))
    tasks.append(
        Task(
            "Reverse DNS (PTR)",
            ["dig", "-x", target, "+short"],
            outdir / "reverse_dns.txt",
            required_tools=["dig"],
            condition=bool(IP_RE.match(target)),
        )
    )
    tasks.append(Task("Fast nmap top ports", ["nmap", "-T4", "-F", target], outdir / "nmap_fast.txt", required_tools=["nmap"]))
    tasks.append(
        Task(
            "Full nmap (top 1000)",
            ["nmap", "-T4", "-Pn", target],
            outdir / "nmap_top1000.txt",
            required_tools=["nmap"],
            condition=opts.deep,
        )
    )
    tasks.append(
        Task(
            "Service version scan",
            ["nmap", "-sV", "-T4", target],
            outdir / "nmap_services.txt",
            required_tools=["nmap"],
            condition=opts.deep,
        )
    )

    tracer_cmd = _traceroute_cmd()
    if tracer_cmd:
        tasks.append(
            Task(
                "Traceroute",
                tracer_cmd + [target],
                outdir / "traceroute.txt",
                required_tools=[tracer_cmd[0]],
                condition=bool(opts.trace or opts.deep),
            )
        )

    # HTTP(S) headers only if reachable or forced
    if opts.no_reachability or http_reachable(target):
        tasks.append(
            Task("HTTP Headers", ["curl", "-m", "15", "-I", f"http://{target}"], outdir / "headers_http.txt", required_tools=["curl"])
        )
    if opts.no_reachability or https_reachable(target):
        tasks.append(
            Task("HTTPS Headers", ["curl", "-m", "15", "-I", f"https://{target}"], outdir / "headers_https.txt", required_tools=["curl"])
        )
        tasks.append(
            Task("SSL Scan", ["sslscan", target], outdir / "sslscan.txt", required_tools=["sslscan"], condition=bool(opts.ssl or opts.deep))
        )

    # Technology fingerprint
    tasks.append(
        Task("WhatWeb", ["whatweb", f"http://{target}"], outdir / "whatweb.txt", required_tools=["whatweb"], condition=bool(opts.tech or opts.deep))
    )

    # Subdomain enumeration
    tasks.append(
        Task(
            "sublist3r",
            ["sublist3r", "-d", target, "-o", str(outdir / "subdomains.txt")],
            outdir / "sublist3r.log",
            required_tools=["sublist3r"],
            direct_output=True,
        )
    )
    tasks.append(
        Task("dnsrecon", ["dnsrecon", "-d", target], outdir / "dnsrecon.txt", required_tools=["dnsrecon"], condition=opts.deep)
    )
    tasks.append(
        Task(
            "theHarvester",
            ["theHarvester", "-d", target, "-b", "all"],
            outdir / "theharvester.txt",
            required_tools=["theHarvester"],
            condition=opts.deep,
        )
    )
    tasks.append(
        Task(
            "Assetfinder",
            ["assetfinder", "--subs-only", target],
            outdir / "assetfinder.txt",
            required_tools=["assetfinder"],
            condition=opts.deep,
        )
    )
    tasks.append(
        Task("Amass enum", ["amass", "enum", "-d", target], outdir / "amass_enum.txt", required_tools=["amass"], condition=opts.deep)
    )

    # Screenshots
    tasks.append(
        Task(
            "gowitness (http)",
            ["gowitness", "single", "-u", f"http://{target}", "--destination", str(outdir)],
            outdir / "gowitness_http.log",
            required_tools=["gowitness"],
            condition=opts.deep,
            direct_output=True,
        )
    )
    tasks.append(
        Task(
            "gowitness (https)",
            ["gowitness", "single", "-u", f"https://{target}", "--destination", str(outdir)],
            outdir / "gowitness_https.log",
            required_tools=["gowitness"],
            condition=bool(opts.deep and (opts.no_reachability or https_reachable(target))),
            direct_output=True,
        )
    )

    # ASN / BGP (if IP)
    tasks.append(
        Task(
            "whois - IP net range",
            ["whois", target],
            outdir / "whois_ip.txt",
            required_tools=["whois"],
            condition=bool(IP_RE.match(target) and opts.deep),
        )
    )

    # Passive DNS via dig
    tasks.append(Task("dig SOA", ["dig", target, "SOA", "+noall", "+answer"], outdir / "dns_soa.txt", required_tools=["dig"]))
    tasks.append(Task("dig A", ["dig", target, "A", "+short"], outdir / "dns_a.txt", required_tools=["dig"]))
    tasks.append(Task("dig AAAA", ["dig", target, "AAAA", "+short"], outdir / "dns_aaaa.txt", required_tools=["dig"]))

    # Filter tasks via --only / --exclude
    if getattr(opts, "only", None):
        wanted = {x.strip().lower() for x in opts.only.split(",") if x.strip()}
        tasks = [t for t in tasks if t.name.lower() in wanted]
    elif getattr(opts, "exclude", None):
        banned = {x.strip().lower() for x in opts.exclude.split(",") if x.strip()}
        tasks = [t for t in tasks if t.name.lower() not in banned]

    return tasks


# ------------------ Listing ------------------ #
def list_all_task_names(opts: argparse.Namespace) -> List[str]:
    # Build with a sample domain and IP to capture both domain-only and IP-only tasks
    fake_opts = argparse.Namespace(**vars(opts))
    # Maximize inclusion when listing
    fake_opts.deep = True
    fake_opts.tech = True
    fake_opts.ssl = True
    fake_opts.trace = True
    fake_opts.no_reachability = True
    fake_opts.only = None
    fake_opts.exclude = None

    outdir = Path(".") / "__listing__"
    ensure_dir(outdir)

    names: Set[str] = set()
    for target in ("example.com", "8.8.8.8"):
        for t in build_tasks(target, outdir, fake_opts):
            names.add(t.name)

    # Clean up temporary listing dir if empty
    try:
        if outdir.exists() and not any(outdir.iterdir()):
            outdir.rmdir()
    except Exception:
        pass

    return sorted(names)


# ------------------ Main Flow ------------------ #
def setup_logging(outdir: Path, verbose: bool) -> logging.Logger:
    log_file = outdir / "recon.log"
    handlers: List[logging.Handler] = []
    fh = logging.FileHandler(log_file, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    handlers.append(fh)
    ch = logging.StreamHandler()
    ch_fmt = logging.Formatter("%(message)s")
    ch.setFormatter(ch_fmt)
    handlers.append(ch)

    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, handlers=handlers, force=True)
    return logging.getLogger("recon")


def print_banner() -> None:
    print(color(BANNER, "cyan"))


def summarize(tasks: Iterable[Task]) -> Dict[str, int]:
    counts: Dict[str, int] = {"OK": 0, "FAIL": 0, "SKIPPED": 0}
    for t in tasks:
        counts[t.status] = counts.get(t.status, 0) + 1
    return counts


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Enhanced Recon Toolkit")
    parser.add_argument("--target", "-t", help="Domain or IP to recon")
    parser.add_argument("--tech", action="store_true", help="Run technology detection (WhatWeb)")
    parser.add_argument("--ssl", action="store_true", help="Run SSL scan if HTTPS reachable")
    parser.add_argument("--trace", action="store_true", help="Run traceroute")
    parser.add_argument("--deep", action="store_true", help="Run extended / aggressive modules")
    parser.add_argument("--outdir", help="Output base directory (default: ./recon-results)", default="recon-results")
    parser.add_argument("--workers", type=int, default=6, help="Max concurrent workers (default 6)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-task timeout seconds (default 180)")
    parser.add_argument("--only", help="Comma-separated list of task names to include (exact match, case-insensitive)")
    parser.add_argument("--exclude", help="Comma-separated list of task names to exclude")
    parser.add_argument("--no-html", action="store_true", help="Do not generate HTML report")
    parser.add_argument("--json", action="store_true", help="Generate JSON summary (tasks.json)")
    parser.add_argument("--no-reachability", action="store_true", help="Skip reachability probes; assume all services reachable")
    parser.add_argument("--list", action="store_true", help="List all potential tasks and exit")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging (debug)")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    args = parse_args(argv)

    # Handle listing early (no target required)
    if args.list:
        print("\nAvailable tasks:")
        for name in list_all_task_names(args):
            print(f"- {name}")
        print("\n(Use --only or --exclude to refine selection when running.)")
        return

    if not args.target:
        try:
            args.target = input("Target (domain or IP): ").strip()
        except KeyboardInterrupt:
            print("\nAborted.")
            return

    if not args.target:
        print("No target provided.")
        sys.exit(1)

    if not validate_target(args.target):
        print(f"[!] Target '{args.target}' does not look like a valid domain or IP.")
        # Not exiting hard; allow unusual internal hostnames if user insists
        try:
            confirm = input("Proceed anyway? (y/N): ").strip().lower()
        except KeyboardInterrupt:
            print("\nAborted.")
            return
        if confirm != "y":
            sys.exit(1)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    session_dir = Path(args.outdir) / f"{args.target}_{timestamp}"
    ensure_dir(session_dir)

    log = setup_logging(session_dir, args.verbose)
    print_banner()
    print(f"[*] Target: {args.target}")
    print(f"[*] Output directory: {session_dir}")

    # Build tasks
    tasks = build_tasks(args.target, session_dir, args)
    if not tasks:
        print("[!] No tasks to run (check your filters).")
        return

    # Apply override timeout
    for t in tasks:
        t.timeout = args.timeout

    log.info("Starting recon on %s. Tasks: %d", args.target, len(tasks))

    # Execute tasks concurrently
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
        futures = {executor.submit(run_task, task, log): task for task in tasks}
        for fut in concurrent.futures.as_completed(futures):
            # Access result to propagate exceptions (already handled inside run_task)
            fut.result()
            # Progress line
            counts = summarize(tasks)
            with LOCK:
                msg = f"[Progress] OK:{counts.get('OK',0)} FAIL:{counts.get('FAIL',0)} SKIPPED:{counts.get('SKIPPED',0)} / {len(tasks)}"
                print(msg, end="\r", flush=True)

    # Final newline after progress overwriting
    print()

    counts = summarize(tasks)
    total_ok = counts.get("OK", 0)
    total_fail = counts.get("FAIL", 0)
    total_skip = counts.get("SKIPPED", 0)
    print(color(f"\n[+] Completed. OK:{total_ok} FAIL:{total_fail} SKIPPED:{total_skip}", "green"))

    if args.json:
        summary_path = session_dir / "tasks.json"
        data = {
            "target": args.target,
            "generated_utc": datetime.utcnow().isoformat() + "Z",
            "counts": counts,
            "tasks": [t.to_dict() for t in tasks],
        }
        safe_write(summary_path, json.dumps(data, indent=2))
        print(f"[+] JSON summary: {summary_path}")

    if not args.no_html:
        html_path = generate_html_report(session_dir, tasks, args.target)
        print(f"[+] HTML report: {html_path}")

    print(f"[+] Logs: {session_dir / 'recon.log'}")
    log.info("Recon complete.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        sys.exit(130)
