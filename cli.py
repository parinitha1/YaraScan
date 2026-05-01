"""
cli.py - Command-line interface for the YARA File Scanner

Usage:
    python cli.py scan <target> --rules <rules_dir> [options]

Examples:
    python cli.py scan ./samples --rules ./rules
    python cli.py scan ./samples --rules ./rules --output report.html --json
    python cli.py scan /path/to/folder --rules ./rules --no-recursive
"""

import argparse
import sys
import os
from pathlib import Path
from datetime import datetime

from scanner import load_rules, scan_file, scan_directory
from report import generate_html_report, generate_json_report


def print_banner():
    print("""
 ██  ██  █████  ██████   █████      ███████  ██████  █████  ███    ██
  ██  ██ ██   ██ ██   ██ ██   ██     ██      ██      ██   ██ ████   ██
   ████  ███████ ██████  ███████     ███████ ██      ███████ ██ ██  ██
    ██   ██   ██ ██   ██ ██   ██          ██ ██      ██   ██ ██  ██ ██
    ██   ██   ██ ██   ██ ██   ██     ███████  ██████ ██   ██ ██   ████

  Static File Analysis Tool  |  github.com/yourname/yara-scanner
""")


def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="YARA-based static file scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py scan ./samples --rules ./rules
  python cli.py scan ./samples --rules ./rules --output results.html --json
  python cli.py scan /tmp/suspicious --rules ./rules --no-recursive
        """
    )

    parser.add_argument("command",
        choices=["scan"],
        help="Command to run (currently: scan)")

    parser.add_argument("target",
        help="File or directory to scan")

    parser.add_argument("--rules", "-r",
        default="./rules",
        help="Directory containing .yar rule files (default: ./rules)")

    parser.add_argument("--output", "-o",
        default=None,
        help="Output HTML report path (default: report_<timestamp>.html)")

    parser.add_argument("--json",
        action="store_true",
        help="Also generate a JSON report")

    parser.add_argument("--no-recursive",
        action="store_true",
        help="Don't scan subdirectories (flat scan only)")

    args = parser.parse_args()

    # ---- Validate inputs ----
    target_path = Path(args.target)
    if not target_path.exists():
        print(f"[!] Error: Target does not exist: {args.target}")
        sys.exit(1)

    rules_path = Path(args.rules)
    if not rules_path.exists():
        print(f"[!] Error: Rules directory not found: {args.rules}")
        sys.exit(1)

    # ---- Load rules ----
    print(f"[*] Loading rules from: {args.rules}")
    try:
        compiled_rules = load_rules(args.rules)
    except Exception as e:
        print(f"[!] Failed to load rules: {e}")
        sys.exit(1)

    # ---- Scan ----
    print(f"[*] Target: {args.target}")
    if target_path.is_file():
        results = [scan_file(str(target_path), compiled_rules)]
    else:
        results = scan_directory(
            str(target_path),
            compiled_rules,
            recursive=not args.no_recursive
        )

    # ---- Summary ----
    flagged = [r for r in results if not r.is_clean and not r.error]
    clean = [r for r in results if r.is_clean]
    errors = [r for r in results if r.error]

    print(f"\n{'='*50}")
    print(f"  SCAN COMPLETE")
    print(f"  Files scanned : {len(results)}")
    print(f"  Flagged       : {len(flagged)}")
    print(f"  Clean         : {len(clean)}")
    print(f"  Errors        : {len(errors)}")
    print(f"{'='*50}\n")

    if flagged:
        print("[!] Flagged files:")
        for r in flagged:
            rules_hit = ", ".join(m.rule_name for m in r.matches)
            print(f"    ⚡ {r.filename} [{r.severity.upper()}] → {rules_hit}")
        print()

    # ---- Reports ----
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    html_out = args.output or f"report_{timestamp}.html"
    generate_html_report(results, html_out, scan_target=str(target_path.resolve()))

    if args.json:
        json_out = html_out.replace(".html", ".json")
        generate_json_report(results, json_out)

    print(f"\n[✓] Done. Open {html_out} in your browser to view the report.")


if __name__ == "__main__":
    main()
