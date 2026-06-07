#!/usr/bin/env python3
"""
WebPen — AI-powered web penetration testing tool.

Usage:
    python main.py https://target.com
    python main.py https://target.com --modules recon scan
    python main.py https://target.com --params id user --extensions .bak .old
    python main.py https://target.com --chat

IMPORTANT: Only use against systems you have explicit written authorisation to test.
"""

import argparse
import json
import sys
import warnings
from pathlib import Path

# Suppress InsecureRequestWarning for self-signed certs
warnings.filterwarnings("ignore", message="Unverified HTTPS request")

from recon    import run_recon
from scanner  import run_scan
from fuzzer   import run_fuzzer
from ai_core  import (
    analyze_recon,
    analyze_vulnerabilities,
    analyze_fuzzing,
    generate_final_report,
    interactive_chat,
)
from reporter import save_json, save_markdown, make_output_dir


BANNER = r"""
 _____     _      ___  ___
|  |  |___| |_   / _ \| __|  AI-powered web pentesting
|  |  | -_| . \ |  __/| _|   for authorised engagements
|_____|___|___|_| \___||___|

"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="webpen",
        description="AI-powered web pentesting tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("target", help="Target URL (e.g. https://example.com)")
    p.add_argument(
        "--modules", "-m",
        nargs="+",
        choices=["recon", "scan", "fuzz", "all"],
        default=["all"],
        help="Modules to run (default: all)",
    )
    p.add_argument(
        "--params", "-p",
        nargs="+",
        default=None,
        metavar="PARAM",
        help="Extra GET parameters to fuzz (e.g. --params id page user)",
    )
    p.add_argument(
        "--wordlist", "-w",
        default=None,
        metavar="FILE",
        help="Custom wordlist file for directory fuzzing (one path per line)",
    )
    p.add_argument(
        "--extensions", "-e",
        nargs="+",
        default=None,
        metavar="EXT",
        help="File extensions to append during fuzzing (e.g. .bak .old .php)",
    )
    p.add_argument(
        "--threads", "-t",
        type=int,
        default=20,
        help="Worker threads (default: 20)",
    )
    p.add_argument(
        "--no-ai",
        action="store_true",
        help="Skip AI analysis (raw results only)",
    )
    p.add_argument(
        "--chat",
        action="store_true",
        help="After scan, enter interactive AI chat with full context",
    )
    p.add_argument(
        "--output", "-o",
        default=None,
        metavar="DIR",
        help="Output directory (default: auto-generated under results/)",
    )
    return p


def load_wordlist(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="ignore") as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


# ── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    print(BANNER)
    target = args.target
    if not target.startswith("http"):
        target = "https://" + target
        print(f"[*] Assuming HTTPS - target: {target}")

    run_all  = "all" in args.modules
    do_recon = run_all or "recon" in args.modules
    do_scan  = run_all or "scan"  in args.modules
    do_fuzz  = run_all or "fuzz"  in args.modules

    out_dir   = args.output or make_output_dir(target)
    Path(out_dir).mkdir(parents=True, exist_ok=True)   # ensure dir exists (manual --output)
    wordlist  = load_wordlist(args.wordlist) if args.wordlist else None

    raw_results: dict = {"target": target}
    ai_results:  dict = {}

    # ── Phase 1: Recon ────────────────────────────────────────────────────
    if do_recon:
        print("\n" + "="*60)
        print(" PHASE 1 - RECONNAISSANCE")
        print("="*60)
        recon_data = run_recon(target)
        raw_results["recon"] = recon_data
        save_json(recon_data, f"{out_dir}/recon.json")

        if not args.no_ai:
            print("\n[AI] Analysing recon data ...")
            ai_results["recon"] = analyze_recon(recon_data)
            save_json(ai_results["recon"], f"{out_dir}/recon_ai.json")

    # ── Phase 2: Vulnerability scan ──────────────────────────────────────
    if do_scan:
        print("\n" + "="*60)
        print(" PHASE 2 - VULNERABILITY SCAN")
        print("="*60)
        scan_data = run_scan(target, extra_params=args.params)
        raw_results["scan"] = scan_data
        save_json(scan_data, f"{out_dir}/scan.json")

        _print_scan_summary(scan_data)

        if not args.no_ai:
            print("\n[AI] Analysing vulnerabilities ...")
            ai_results["vulns"] = analyze_vulnerabilities(scan_data)
            save_json(ai_results["vulns"], f"{out_dir}/scan_ai.json")

    # ── Phase 3: Fuzzing ─────────────────────────────────────────────────
    if do_fuzz:
        print("\n" + "="*60)
        print(" PHASE 3 - DIRECTORY FUZZING")
        print("="*60)
        fuzz_data = run_fuzzer(target, wordlist=wordlist, threads=args.threads, extensions=args.extensions)
        raw_results["fuzz"] = fuzz_data
        save_json(fuzz_data, f"{out_dir}/fuzz.json")

        _print_fuzz_summary(fuzz_data)

        if not args.no_ai:
            print("\n[AI] Analysing discovered paths ...")
            ai_results["fuzz"] = analyze_fuzzing(fuzz_data)
            save_json(ai_results["fuzz"], f"{out_dir}/fuzz_ai.json")

    # ── Final AI report ──────────────────────────────────────────────────
    if not args.no_ai and ai_results:
        print("\n" + "="*60)
        print(" GENERATING FINAL REPORT")
        print("="*60)
        final_report = generate_final_report(
            target=target,
            recon_analysis = ai_results.get("recon", {}),
            vuln_analysis  = ai_results.get("vulns", {}),
            fuzz_analysis  = ai_results.get("fuzz",  {}),
        )
        save_json(final_report, f"{out_dir}/report.json")
        save_markdown(final_report, raw_results, f"{out_dir}/report.md")

        _print_final_summary(final_report)

        if args.chat:
            context = {**raw_results, "ai_analysis": ai_results, "final_report": final_report}
            interactive_chat(context)

    elif args.no_ai:
        # Save raw results only
        save_json(raw_results, f"{out_dir}/raw_results.json")

    print(f"\n[DONE] Results saved in: {out_dir}/")


# ── Pretty printers ───────────────────────────────────────────────────────────

def _print_scan_summary(data: dict) -> None:
    s = data.get("summary", {})
    print(f"\n  Findings: {s.get('total', 0)} total")
    for k, v in s.items():
        if k != "total" and v:
            print(f"    + {k}: {v}")


def _print_fuzz_summary(data: dict) -> None:
    s = data.get("summary", {})
    print(f"\n  Probed: {s.get('probed', 0)} paths")
    print(f"  Found:  {s.get('found',  0)} accessible")
    print(f"  Sensitive: {s.get('sensitive', 0)}")
    for item in data.get("sensitive", []):
        print(f"    [!] [{item['status']}] {item['url']}")


def _print_final_summary(report: dict) -> None:
    risk = report.get("risk_rating", "Unknown")
    colors = {"Critical": "\033[91m", "High": "\033[93m", "Medium": "\033[33m", "Low": "\033[92m"}
    color  = colors.get(risk, "")
    reset  = "\033[0m"
    print(f"\n  Overall Risk: {color}{risk}{reset}")
    top = report.get("top_findings", [])
    if top:
        print("  Top findings:")
        for f in top[:5]:
            if isinstance(f, dict):
                print(f"    + {f.get('name', f.get('title', str(f)))}")


if __name__ == "__main__":
    main()
