#!/usr/bin/env python3

import argparse
import csv
import ipaddress
import json
import sys
from pathlib import Path


IOC_TYPES = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256")


def detect_type(value):
    value = value.strip()
    if "://" in value:
        return "url"
    try:
        ipaddress.ip_address(value)
        return "ipv4" if "." in value else "ipv6"
    except ValueError:
        pass
    if len(value) == 32 and all(c in "0123456789abcdefABCDEF" for c in value):
        return "md5"
    if len(value) == 40 and all(c in "0123456789abcdefABCDEF" for c in value):
        return "sha1"
    if len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value):
        return "sha256"
    if "." in value and " " not in value:
        return "domain"
    return "unknown"


def parse_tags(tags):
    if tags is None:
        return []
    if isinstance(tags, list):
        return sorted({str(tag).strip().lower() for tag in tags if str(tag).strip()})
    return sorted({tag.strip().lower() for tag in str(tags).split(",") if tag.strip()})


def parse_records(path):
    path = Path(path)
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            return [dict(row) for row in csv.DictReader(handle)]

    with path.open("r", encoding="utf-8") as handle:
        text = handle.read()
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        records = []
        for line in text.splitlines():
            if line.strip():
                records.append(json.loads(line))
        return records


def analyze(records):
    indicators = {}
    for record in records:
        value = str(record.get("value", "")).strip()
        if not value:
            continue
        ioc_type = detect_type(value)
        if ioc_type not in IOC_TYPES:
            continue

        key = (ioc_type, value.lower())
        confidence = max(0, min(100, int(record.get("confidence", 50) or 50)))
        source = str(record.get("source", "Unknown")).strip() or "Unknown"
        tags = parse_tags(record.get("tags"))
        first_seen = str(record.get("first_seen", "")).strip()

        if key not in indicators:
            indicators[key] = {
                "type": ioc_type,
                "value": value,
                "confidence": confidence,
                "sources": [],
                "tags": [],
                "first_seen": first_seen,
            }

        item = indicators[key]
        item["confidence"] = max(item["confidence"], confidence)
        if source not in item["sources"]:
            item["sources"].append(source)
        item["tags"] = sorted(set(item["tags"]).union(tags))
        if first_seen and (not item["first_seen"] or first_seen < item["first_seen"]):
            item["first_seen"] = first_seen

    results = []
    high_risk_tags = {"malware", "ransomware", "c2", "command-and-control", "credential-theft"}
    for item in indicators.values():
        score = item["confidence"]
        if set(item["tags"]).intersection(high_risk_tags):
            score = min(100, score + 10)
        item["risk_score"] = score
        item["sources"] = sorted(item["sources"])
        results.append(item)

    return sorted(results, key=lambda item: (-item["risk_score"], item["type"], item["value"].lower()))


def export_json(results, output):
    output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


def export_csv(results, output):
    fields = ["type", "value", "confidence", "risk_score", "sources", "tags", "first_seen"]
    with output.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for item in results:
            row = dict(item)
            row["sources"] = ";".join(row["sources"])
            row["tags"] = ";".join(row["tags"])
            writer.writerow(row)


def print_csv(results):
    fields = ["type", "value", "confidence", "risk_score", "sources", "tags", "first_seen"]
    writer = csv.DictWriter(sys.stdout, fieldnames=fields)
    writer.writeheader()
    for item in results:
        row = dict(item)
        row["sources"] = ";".join(row["sources"])
        row["tags"] = ";".join(row["tags"])
        writer.writerow(row)


def main():
    parser = argparse.ArgumentParser(description="Analyze and normalize threat intelligence feed data.")
    parser.add_argument("input", help="Input CSV or JSON file")
    parser.add_argument("--format", choices=("json", "csv"), default="json", help="Output format")
    parser.add_argument("--output", help="Output file (prints to stdout when omitted)")
    args = parser.parse_args()

    try:
        results = analyze(parse_records(args.input))
        if args.output:
            output = Path(args.output)
            if args.format == "json":
                export_json(results, output)
            else:
                export_csv(results, output)
        else:
            if args.format == "json":
                print(json.dumps(results, indent=2))
            else:
                print_csv(results)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
