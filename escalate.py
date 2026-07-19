#!/usr/bin/env python3
import argparse
import sys

from core.registry import get_checks
from core.findings import sort_findings, dedupe_findings
from core.colors import status, print_finding, C
from core.recommendations import get_manual_followups

BANNER = r"""
███████╗███████╗ ██████╗ █████╗ ██╗      █████╗ ████████╗███████╗
██╔════╝██╔════╝██╔════╝██╔══██╗██║     ██╔══██╗╚══██╔══╝██╔════╝
█████╗  ███████║██║     ███████║██║     ███████║   ██║   █████╗  
██╔══╝  ╚════██║██║     ██╔══██║██║     ██╔══██║   ██║   ██╔══╝  
███████╗███████║╚██████╗██║  ██║███████╗██║  ██║   ██║   ███████╗
╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝   ╚══════╝
              Linux Privilege Enumeration Tool
"""


def parse_args():
    p = argparse.ArgumentParser(
        description="Local Linux privilege escalation checker with a judged, prioritized output."
    )
    p.add_argument("--target", default="local", help="'local' for now; remote targets later")
    p.add_argument("--full", action="store_true", help="run every check")
    p.add_argument("--quick", action="store_true", help="run only the fastest highest-signal checks")
    p.add_argument("--only", help="comma-separated list of specific check names to run")
    p.add_argument("--skip", help="comma-separated list of check names to exclude")
    return p.parse_args()


def main():
    print(f"{C.GREEN}{BANNER}{C.RESET}")
    args = parse_args()

    if args.quick:
        tier = "quick"
    elif args.full:
        tier = "full"
    else:
        tier = "default"

    checks = get_checks(only=args.only, skip=args.skip, tier=tier)

    if not checks:
        status("No checks matched your filters.", "warn")
        sys.exit(1)

    status(f"Running {len(checks)} check(s) [tier={tier}] against target={args.target}", "info")
    print()

    all_findings = []
    for name, cfg in checks.items():
        label = cfg.get("label", name)
        status(f"{label}...", "info")
        try:
            results = cfg["fn"]()
            all_findings.extend(results)
        except Exception as e:
            status(f"{label} failed: {e}", "warn")

    all_findings = dedupe_findings(all_findings)
    all_findings = sort_findings(all_findings)

    print()
    print(f"{C.BOLD}=== Findings ({len(all_findings)}) ==={C.RESET}")
    if not all_findings:
        status("No findings from the checks that ran.", "safe")
    for finding in all_findings:
        print_finding(finding)

    dynamic_manual, static_manual = get_manual_followups(all_findings)

    print()
    print(f"{C.BOLD}=== Manual Follow-up Recommended ==={C.RESET}")
    if dynamic_manual:
        print(f"{C.YELLOW}From this scan (needs your eyes, tool couldn't confirm):{C.RESET}")
        for item in dynamic_manual:
            print(f"  - {item['label']}")
            print(f"    {C.CYAN}try: {item['command']}{C.RESET}")
    print(f"{C.GREY}General checks the tool can't judge automatically:{C.RESET}")
    for item in static_manual:
        print(f"  - {item['label']}")
        print(f"    {C.CYAN}try: {item['command']}{C.RESET}")


if __name__ == "__main__":
    main()
