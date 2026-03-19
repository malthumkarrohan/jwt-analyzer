#!/usr/bin/env python3
"""
jwt-analyzer CLI

Usage:
  python -m jwt_analyzer <token>
  python -m jwt_analyzer <token> --wordlist /path/to/rockyou.txt
  python -m jwt_analyzer <token> --format json
  echo "<token>" | python -m jwt_analyzer -
"""

import argparse
import json
import sys

from .analyzer import analyze, AnalysisResult, JWTComponents


SEVERITY_COLOR = {
    "critical": "\033[91m",
    "high":     "\033[91m",
    "medium":   "\033[93m",
    "low":      "\033[94m",
    "info":     "\033[37m",
}
RESET = "\033[0m"
BOLD  = "\033[1m"

USE_COLOR = sys.stdout.isatty()


def _c(text: str, color: str) -> str:
    return f"{color}{text}{RESET}" if USE_COLOR else text


def print_terminal(result: AnalysisResult) -> None:
    t = result.token
    print()
    print(_c("  JWT Analysis", BOLD))
    print(f"  Algorithm : {t.algorithm}")
    print(f"  Type      : {t.token_type}")
    if t.key_id:
        print(f"  kid       : {t.key_id}")
    print()
    print("  Header:")
    for k, v in t.header.items():
        print(f"    {k}: {v}")
    print()
    print("  Payload:")
    for k, v in t.payload.items():
        print(f"    {k}: {v}")
    print()

    if not result.findings:
        print(_c("  No issues found.", "\033[92m"))
        return

    print(f"  Findings ({len(result.findings)} total):")
    print()
    for f in result.findings:
        color = SEVERITY_COLOR.get(f.severity, "")
        badge = _c(f"[{f.severity.upper()}]", color)
        print(f"  {badge}  {f.title}")
        print(f"           {f.detail}")
        if f.cve:
            print(f"           CVE: {f.cve}")
        print()


def print_json_output(result: AnalysisResult) -> None:
    out = {
        "header": result.token.header,
        "payload": result.token.payload,
        "algorithm": result.token.algorithm,
        "findings": [
            {
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
                "cve": f.cve or None,
            }
            for f in result.findings
        ],
        "summary": {
            "critical": result.critical_count,
            "high": result.high_count,
        },
    }
    print(json.dumps(out, indent=2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jwt-analyzer",
        description="Decode and analyze a JWT for common security vulnerabilities.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  %(prog)s eyJhbGc...
  %(prog)s eyJhbGc... --wordlist /usr/share/wordlists/rockyou.txt
  %(prog)s eyJhbGc... --format json
  echo "eyJhbGc..." | %(prog)s -
        """,
    )
    p.add_argument("token", help="JWT string, or '-' to read from stdin")
    p.add_argument("--wordlist", metavar="PATH", help="Path to wordlist for HMAC secret brute-force")
    p.add_argument("--format", choices=["terminal", "json"], default="terminal")
    return p


def main() -> None:
    args = build_parser().parse_args()

    raw = sys.stdin.read().strip() if args.token == "-" else args.token

    try:
        result = analyze(raw, wordlist=args.wordlist)
    except ValueError as e:
        print(f"[error] {e}", file=sys.stderr)
        sys.exit(1)

    if args.format == "json":
        print_json_output(result)
    else:
        print_terminal(result)

    if result.critical_count > 0:
        sys.exit(2)


if __name__ == "__main__":
    main()
