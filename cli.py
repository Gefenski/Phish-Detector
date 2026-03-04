"""Command-line interface for Phish Detector."""

import argparse
import sys
import json

from phish_detector.detector import PhishDetector


RISK_COLORS = {
    "safe": "\033[92m",
    "low": "\033[92m",
    "medium": "\033[93m",
    "high": "\033[91m",
    "critical": "\033[1;91m",
}
RESET = "\033[0m"
BOLD = "\033[1m"


def colorize(text: str, risk: str) -> str:
    return f"{RISK_COLORS.get(risk, '')}{text}{RESET}"


def print_result(result, verbose: bool = False) -> None:
    score = result.threat_score
    risk = result.risk_level

    print(f"\n{BOLD}{'=' * 50}{RESET}")
    print(f"  {BOLD}Phish Detector - Scan Result{RESET}")
    print(f"{'=' * 50}")
    print(f"  Type:         {result.input_type.upper()}")
    print(f"  Threat Score: {colorize(f'{score}/100', risk)}")
    print(f"  Risk Level:   {colorize(risk.upper(), risk)}")
    print(f"  Phishing:     {colorize('YES' if result.is_phishing else 'NO', risk)}")

    signals = result.details.get("top_signals", [])
    if signals:
        print(f"\n  {BOLD}Signals:{RESET}")
        for signal in signals:
            print(f"    ⚠  {signal}")
    else:
        print(f"\n  ✓  No suspicious signals detected")

    if verbose:
        print(f"\n  {BOLD}Features:{RESET}")
        features = result.details.get("features", {})
        for k, v in features.items():
            print(f"    {k}: {v}")

    print()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="phish-detector",
        description="ML-powered phishing email and URL detector",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    url_parser = subparsers.add_parser("url", help="Scan a URL")
    url_parser.add_argument("target", help="URL to scan")
    url_parser.add_argument("-v", "--verbose", action="store_true", help="Show all features")
    url_parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    email_parser = subparsers.add_parser("email", help="Scan email content")
    email_parser.add_argument("--body", required=True, help="Email body text")
    email_parser.add_argument("--sender", default="", help="Sender email address")
    email_parser.add_argument("--subject", default="", help="Email subject line")
    email_parser.add_argument("-v", "--verbose", action="store_true", help="Show all features")
    email_parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    batch_parser = subparsers.add_parser("batch", help="Scan multiple URLs from a file")
    batch_parser.add_argument("file", help="Text file with one URL per line")
    batch_parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    detector = PhishDetector()

    if args.command == "url":
        result = detector.scan_url(args.target)
        if args.as_json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print_result(result, verbose=args.verbose)

    elif args.command == "email":
        result = detector.scan_email(args.body, args.sender, args.subject)
        if args.as_json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print_result(result, verbose=args.verbose)

    elif args.command == "batch":
        with open(args.file) as f:
            urls = [line.strip() for line in f if line.strip()]
        results = detector.scan_batch_urls(urls)
        if args.as_json:
            print(json.dumps([r.to_dict() for r in results], indent=2))
        else:
            for r in results:
                print_result(r)


if __name__ == "__main__":
    main()
