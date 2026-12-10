#!/usr/bin/env python3
"""
Garland AI Shield — AI Intrusion Guard (demo / educational only)
===============================================================
A small, honest log monitor. It reads a text log file, looks for
suspicious patterns, scores each event, prints alerts, and writes a
suggested blocklist file for a human to review.

What it does:
  - Scans a log file line by line (or the built-in sample log in --demo)
  - Flags failed logins, rapid requests from one IP, SQL-injection
    strings, prompt-injection strings, and unusual API calls
  - Scores each event and prints a plain-English alert
  - Writes suspicious IPs to a blocklist file — a LIST ONLY

What it does NOT do:
  - It does NOT change any firewall, router, or server rules.
  - It does NOT block, ban, or disconnect anyone by itself.
  - It does NOT scan networks, attack anything, or bypass anything.
  - It does NOT stop all hacking or all AI attacks. No tool can
    honestly promise that. It is a first-look monitor, not a
    firewall, WAF, audit, or professional security review.

A human must review the blocklist before acting on it. A wrong
block can lock out a real customer.

Usage:
  python3 ai_shield.py --demo
  python3 ai_shield.py --log /path/to/your.log
  python3 ai_shield.py --log /path/to/your.log --out blocklist.txt --config config.example.json

Standard library only. No network access. No API key needed.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

# ---------------------------------------------------------------------------
# Defaults — override with a config file (see config.example.json)
# ---------------------------------------------------------------------------
DEFAULT_CONFIG = {
    "failed_login_threshold": 5,      # failed logins from one IP = alert
    "requests_per_minute_threshold": 30,  # requests from one IP in a minute = alert
    "score_alert_threshold": 5,       # score at or above this = alert
    "score_block_threshold": 8,       # score at or above this = suggest blocklist
}

# ---------------------------------------------------------------------------
# Patterns: each is (name, regex, score, plain-English note)
# ---------------------------------------------------------------------------
PATTERNS = [
    ("failed_login",
     re.compile(r"failed login|login failed|authentication failed|401 unauthorized",
                re.IGNORECASE), 2, "Failed login attempt"),
    ("sql_injection",
     re.compile(r"(\bor\s+1\s*=\s*1\b|union\s+select|drop\s+table|'\s*or\s*'|;\s*select)",
                re.IGNORECASE), 5, "Possible SQL injection string"),
    ("prompt_injection",
     re.compile(r"(ignore (all )?(previous|prior|above) instructions|"
                r"you are now|system prompt|reveal your (system )?prompt|"
                r"disregard (all )?(previous|prior) instructions|"
                r"jailbreak|do anything now)",
                re.IGNORECASE), 5, "Possible prompt-injection string in input"),
    ("path_traversal",
     re.compile(r"(\.\./|\.\.\\|/etc/passwd|/\.env)", re.IGNORECASE),
     4, "Possible path-traversal / sensitive-file probe"),
    ("admin_probe",
     re.compile(r"(/admin|/wp-admin|/phpmyadmin|/\.git|/actuator)", re.IGNORECASE),
     2, "Probe of an admin / sensitive endpoint"),
    ("unusual_api_call",
     re.compile(r"(/api/(admin|keys|tokens|export)|DELETE\s+/api|"
                r"POST\s+/api/(users|roles|permissions))", re.IGNORECASE),
     4, "Unusual or privileged API call"),
    ("rapid_request_marker",
     re.compile(r"rate|burst|flood", re.IGNORECASE),
     1, "Log already marks this as a rapid / burst request"),
]

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Timestamps like 2026-12-10T10:00:01 or 10:00:01 — used only to group
# requests into the same minute, for the rapid-request check.
TIME_RE = re.compile(r"(\d{2}):(\d{2}):\d{2}")


def load_config(path):
    """Load thresholds from a JSON file, falling back to defaults."""
    config = dict(DEFAULT_CONFIG)
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                user = json.load(f)
            for key, value in user.items():
                if key in config:
                    config[key] = value
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Warning: could not read config {path} ({exc}); "
                  "using defaults.", file=sys.stderr)
    return config


def score_line(line):
    """Return (score, [reasons]) for one log line."""
    score = 0
    reasons = []
    for _name, pattern, points, note in PATTERNS:
        if pattern.search(line):
            score += points
            reasons.append(note)
    return score, reasons


def analyse(lines, config):
    """Analyse lines. Returns (alerts, blocklist_ips, stats)."""
    alerts = []          # list of dicts: line_no, ip, score, reasons, line
    failed_logins = Counter()
    requests_by_ip_minute = Counter()

    for line_no, line in enumerate(lines, start=1):
        line = line.rstrip("\n")
        if not line.strip() or line.strip().startswith("#"):
            continue
        ip_match = IP_RE.search(line)
        ip = ip_match.group(0) if ip_match else "unknown"

        score, reasons = score_line(line)

        # Count failed logins per IP.
        if "Failed login attempt" in reasons:
            failed_logins[ip] += 1

        # Count requests per IP per minute (from the timestamp, if present).
        time_match = TIME_RE.search(line)
        if time_match:
            minute = f"{time_match.group(1)}:{time_match.group(2)}"
            requests_by_ip_minute[(ip, minute)] += 1

        if score >= config["score_alert_threshold"]:
            alerts.append({"line_no": line_no, "ip": ip, "score": score,
                           "reasons": reasons, "line": line})

    # Repeated failed logins: add an alert even if each single line
    # scored below the threshold.
    for ip, count in failed_logins.items():
        if count >= config["failed_login_threshold"]:
            alerts.append({"line_no": None, "ip": ip,
                           "score": 2 * count,
                           "reasons": [f"{count} failed logins from this IP"],
                           "line": f"[summary] {count} failed logins from {ip}"})

    # Rapid requests: many requests from one IP in one minute.
    for (ip, minute), count in requests_by_ip_minute.items():
        if count >= config["requests_per_minute_threshold"]:
            alerts.append({"line_no": None, "ip": ip,
                           "score": 6,
                           "reasons": [f"{count} requests in one minute ({minute})"],
                           "line": f"[summary] {count} requests from {ip} in minute {minute}"})

    alerts.sort(key=lambda a: a["score"], reverse=True)

    blocklist = sorted({a["ip"] for a in alerts
                        if a["score"] >= config["score_block_threshold"]
                        and a["ip"] != "unknown"})
    stats = {
        "lines_scanned": len([ln for ln in lines
                              if ln.strip() and not ln.strip().startswith("#")]),
        "alerts": len(alerts),
        "blocklist_ips": len(blocklist),
        "unique_ips": len({IP_RE.search(ln).group(0) for ln in lines
                           if IP_RE.search(ln)}),
    }
    return alerts, blocklist, stats


def write_blocklist(blocklist, out_path):
    """Write the suggested blocklist. This is a LIST ONLY — it changes
    no firewall or server rules. A human must review it first."""
    header = (
        "# Garland AI Shield — SUGGESTED blocklist (review before use)\n"
        "# Demo / educational only. This file changes NOTHING by itself.\n"
        "# Do NOT feed it straight into a firewall. Check each IP first:\n"
        "# it could be a shared office, a VPN, or a real customer.\n"
    )
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(header)
        for ip in blocklist:
            f.write(f"{ip}\n")
    return out_path


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Garland AI Shield — demo log monitor. "
                    "Flags suspicious log lines; writes a suggested "
                    "blocklist for human review. Changes no firewall rules.")
    parser.add_argument("--demo", action="store_true",
                        help="Run on the built-in sample.log")
    parser.add_argument("--log", default=None,
                        help="Path to a log file to scan")
    parser.add_argument("--out", default="blocklist.txt",
                        help="Where to write the suggested blocklist "
                             "(default: blocklist.txt)")
    parser.add_argument("--config", default=None,
                        help="Optional JSON config file (see config.example.json)")
    args = parser.parse_args(argv)

    if args.demo:
        log_path = Path(__file__).with_name("sample.log")
        print("Running in DEMO mode on sample.log (sample data only).")
    elif args.log:
        log_path = Path(args.log)
    else:
        parser.error("Give --demo or --log <path-to-log-file>.")

    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        print(f"Error: could not read log file {log_path}: {exc}", file=sys.stderr)
        return 1

    config = load_config(args.config)
    alerts, blocklist, stats = analyse(lines, config)

    print(f"\nScanned {stats['lines_scanned']} log lines "
          f"from {stats['unique_ips']} unique IP(s).")
    print(f"Alerts: {stats['alerts']} | "
          f"Suggested blocklist: {stats['blocklist_ips']} IP(s)\n")

    if not alerts:
        print("No alerts. That does NOT mean the system is safe — "
              "it only means nothing in this log matched these patterns.")
    for alert in alerts:
        where = f"line {alert['line_no']}" if alert["line_no"] else "summary"
        print(f"[score {alert['score']}] {where} | {alert['ip']}")
        print(f"  {'; '.join(alert['reasons'])}")
        print(f"  {alert['line'][:200]}")

    out = write_blocklist(blocklist, args.out)
    print(f"\nSuggested blocklist written to: {out}")
    print("REMINDER: this is a list only. Review each IP with a human "
          "before blocking anything. It changes no firewall rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
