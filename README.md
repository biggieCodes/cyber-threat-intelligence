# Cyber Threat Intelligence Feed Analyzer

A beginner-friendly Python project that normalizes, deduplicates, enriches, and exports indicators of compromise (IOCs) from JSON or CSV threat feeds.

## Features

- Detects IP addresses, domains, URLs, MD5, SHA-1, and SHA-256 hashes
- Supports JSON arrays, newline-delimited JSON, and CSV files
- Deduplicates IOCs while preserving sources and tags
- Calculates a confidence-based risk score
- Exports normalized results as JSON or CSV
- Uses only the Python standard library

## Quick start

```bash
python3 cti_analyzer.py sample/sample_feed.csv --format json --output report.json
python3 cti_analyzer.py sample/sample_feed.csv --format csv --output report.csv
python3 -m unittest discover -s tests -v
```

## Input format

CSV and JSON records should use these fields:

| Field | Required | Example |
| --- | --- | --- |
| `value` | Yes | `185.220.101.42` |
| `source` | Yes | `Internal Honeypot` |
| `confidence` | No | `90` |
| `tags` | No | `botnet,tor` |
| `first_seen` | No | `2026-12-12` |

Tags are comma-separated in CSV and may be a comma-separated string or JSON array in JSON.

## Repository structure

```text
cti_analyzer.py       Feed parsing and analysis CLI
sample/sample_feed.csv
tests/test_cti_analyzer.py
```

## Limitations

This project is a local analysis and learning tool. It does not provide live threat feed APIs, attribution claims, or production threat validation. Treat external feed data as untrusted and verify indicators before taking defensive action.

## Contributors

Thanks to these people for contributing to this project:

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/kandan200">
        <img src="https://github.com/kandan200.png" width="100px;" alt="kandan200"/>
        <br />
        <sub><b>kandan200</b></sub>
      </a>
    </td>
  </tr>
</table>
