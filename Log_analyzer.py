import argparse
from collections import Counter
import json
from pathlib import Path
import re


DEFAULT_PATTERNS = {
    "failed_login": re.compile(
        r"(failed password|authentication failure|invalid user)",
        re.IGNORECASE,
    ),
    "sudo_usage": re.compile(r"\bsudo\b", re.IGNORECASE),
    "ssh_session": re.compile(r"\bsshd\b", re.IGNORECASE),
}

IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def is_valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def build_keyword_patterns(keywords: list[str]) -> dict[str, re.Pattern]:
    patterns = {}
    for kw in keywords:
        cleaned = kw.strip()
        if cleaned:
            patterns[f"keyword:{cleaned}"] = re.compile(re.escape(cleaned), re.IGNORECASE)
    return patterns


def analyze_log(log_path: Path, keywords: list[str]) -> dict:
    patterns = {**DEFAULT_PATTERNS, **build_keyword_patterns(keywords)}

    category_counts = Counter({name: 0 for name in patterns})
    category_samples = {name: [] for name in patterns}
    ip_counts = Counter()
    total_lines = 0

    with log_path.open("r", encoding="utf-8", errors="replace") as f:
        for line_num, raw_line in enumerate(f, start=1):
            total_lines += 1
            line = raw_line.rstrip("\r\n")
            matched_in_line = False

            for name, regex in patterns.items():
                if regex.search(line):
                    category_counts[name] += 1
                    matched_in_line = True
                    if len(category_samples[name]) < 5:
                        category_samples[name].append(
                            {"line": line_num, "content": line}
                        )

            if matched_in_line:
                for ip in IPV4_PATTERN.findall(line):
                    if is_valid_ipv4(ip):
                        ip_counts[ip] += 1

    return {
        "file": str(log_path),
        "total_lines": total_lines,
        "detections": dict(category_counts),
        "top_ips": [
            {"ip": ip, "count": count} for ip, count in ip_counts.most_common(10)
        ],
        "samples": category_samples,
    }


def print_report(report: dict) -> None:
    print(f"=== Log Analysis Report: {report['file']} ===")
    print(f"Total lines inspected: {report['total_lines']}\n")

    print("[Detections]")
    for category, count in report["detections"].items():
        print(f"  - {category}: {count}")

    print("\n[Top IPv4 Addresses in Matched Lines]")
    if report["top_ips"]:
        for item in report["top_ips"]:
            print(f"  - {item['ip']}: {item['count']}")
    else:
        print("  - None found")

    print("\n[Sample Matches]")
    for category, samples in report["samples"].items():
        if samples:
            print(f"  * {category}:")
            for s in samples:
                print(f"      Line {s['line']}: {s['content']}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inspect system/auth logs for security events, keywords, and IPv4 addresses."
    )
    parser.add_argument(
        "logfile",
        help="Path to the log file to analyze (e.g., sample.log or /var/log/auth.log)",
    )
    parser.add_argument(
        "-k",
        "--keywords",
        nargs="+",
        default=[],
        help="Additional custom keywords to search for",
    )
    parser.add_argument(
        "-o",
        "--output-json",
        dest="output_json",
        help="Optional path to save the report as JSON",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    log_path = Path(args.logfile)

    if not log_path.exists() or not log_path.is_file():
        print(f"Error: Log file not found -> {log_path}")
        return

    report = analyze_log(log_path, args.keywords)
    print_report(report)

    if args.output_json:
        out_path = Path(args.output_json)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nJSON report saved to: {out_path}")


if __name__ == "__main__":
    main()
