#!/usr/bin/env python3
"""
Xgo AI Shield — AI Intrusion Guard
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

VERSION = "1.3.2"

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
    """Load thresholds from a JSON file, falling back to defaults.
    A missing file warns; a bad file or bad value warns and is ignored —
    never a crash."""
    config = dict(DEFAULT_CONFIG)
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                user = json.load(f)
            if not isinstance(user, dict):
                raise ValueError("config must be a JSON object")
            for key, value in user.items():
                if key in config:
                    try:
                        config[key] = int(value)
                    except (TypeError, ValueError):
                        print(f"Warning: bad {key} in config; using default {config[key]}.",
                              file=sys.stderr)
        except FileNotFoundError:
            print(f"Warning: config file not found: {path}; using defaults.", file=sys.stderr)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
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
        "# Xgo AI Shield — SUGGESTED blocklist (review before use)\n"
        "# This file changes NOTHING by itself.\n"
        "# Do NOT feed it straight into a firewall. Check each IP first:\n"
        "# it could be a shared office, a VPN, or a real customer.\n"
    )
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(header)
        for ip in blocklist:
            f.write(f"{ip}\n")
    return out_path


def write_report(path, alerts, blocklist, stats):
    """Write a realistic HTML report (navy/teal/gold, 18px, tabbed screens)."""
    rows = "".join(
        f"<tr><td>{a['score']}</td><td>{a['ip']}</td><td>{'; '.join(a['reasons'])}</td>"
        f"<td>{a['line'][:120]}</td></tr>" for a in alerts)
    bl = "".join(f"<tr><td>{ip}</td></tr>" for ip in blocklist) or "<tr><td>No IPs suggested for blocking.</td></tr>"
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0"><title>AI Shield — Report</title>
<style>body{{font-family:Arial,sans-serif;background:#F4F6F8;color:#1B2A3A;font-size:18px;margin:0}}
header{{background:#0F2A44;color:#fff;padding:20px 24px}}h1{{margin:0;font-size:26px}}h1 span{{background:#C9A227;color:#1B2A3A;font-size:14px;padding:3px 10px;border-radius:20px}}
nav{{display:flex;gap:8px;background:#fff;border-bottom:2px solid #0E7C7B;padding:10px 24px;flex-wrap:wrap}}
nav button{{font-size:17px;padding:10px 16px;border:1px solid #D8E0E8;background:#fff;border-radius:8px;cursor:pointer}}
nav button.active{{background:#0E7C7B;color:#fff}}main{{max-width:960px;margin:0 auto;padding:24px}}
.card{{background:#fff;border:1px solid #D8E0E8;border-radius:12px;padding:20px;margin-bottom:16px}}
.screen{{display:none}}.screen.active{{display:block}}table{{width:100%;border-collapse:collapse;font-size:17px}}
th,td{{text-align:left;padding:10px;border-bottom:1px solid #D8E0E8}}th{{background:#0F2A44;color:#fff}}
button.primary{{background:#0E7C7B;color:#fff;border:none;padding:12px 18px;font-size:17px;border-radius:8px;cursor:pointer}}</style></head><body>
<header><h1>AI Shield — Log Report <span>v1.3.2</span></h1><p>{stats['lines_scanned']} lines scanned · {stats['alerts']} alerts · {stats['blocklist_ips']} IP(s) suggested</p></header>
<nav><button data-s="overview" class="active">Overview</button><button data-s="alerts">Alerts</button><button data-s="block">Blocklist</button><button data-s="help">Help &amp; Privacy</button></nav><main>
<section class="screen active" id="overview"><div class="card"><h2>Overview</h2><p>Lines scanned: <b>{stats['lines_scanned']}</b> · Unique IPs: <b>{stats['unique_ips']}</b> · Alerts: <b>{stats['alerts']}</b></p><p>Review every alert with a human before acting. A suggested blocklist is a list only — it changes no firewall rules.</p></div></section>
<section class="screen" id="alerts"><div class="card"><h2>Alerts</h2><table><tr><th>Score</th><th>IP</th><th>Reasons</th><th>Line</th></tr>{rows}</table></div></section>
<section class="screen" id="block"><div class="card"><h2>Suggested blocklist</h2><table><tr><th>IP</th></tr>{bl}</table><p><button class="primary" id="copy">Copy blocklist</button></p><p id="msg"></p></div></section>
<section class="screen" id="help"><div class="card"><h2>Help &amp; Privacy</h2><p>Run <code>python3 ai_shield.py --log your.log</code>, or use the built-in sample log. See GUARDRAILS.md for how guardrails work, and PRIVACY.md for privacy: this tool works offline, sends nothing anywhere, and has no account or tracking.</p></div></section></main>
<script>document.querySelectorAll('nav button').forEach(b=>b.addEventListener('click',()=>{{document.querySelectorAll('.screen').forEach(s=>s.classList.remove('active'));document.getElementById(b.dataset.s).classList.add('active');document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('active',x===b));}}));
const cb=document.getElementById('copy');if(cb)cb.addEventListener('click',()=>{{const ips={json.dumps(blocklist)};if(navigator.clipboard)navigator.clipboard.writeText(ips.join(String.fromCharCode(10))).then(()=>document.getElementById('msg').textContent='Blocklist copied.');}});</script></body></html>"""
    Path(path).write_text(html, encoding="utf-8")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Xgo AI Shield — log monitor. "
                    "Flags suspicious log lines; writes a suggested "
                    "blocklist for human review. Changes no firewall rules.")
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    parser.add_argument("--demo", action="store_true",
                        help="Run on the built-in sample.log")
    parser.add_argument("--log", default=None,
                        help="Path to a log file to scan")
    parser.add_argument("--out", default="blocklist.txt",
                        help="Where to write the suggested blocklist "
                             "(default: blocklist.txt)")
    parser.add_argument("--config", default=None,
                        help="Optional JSON config file (see config.example.json)")
    parser.add_argument("--report", default=None, metavar="FILE",
                        help="Also write an HTML report (Overview / Alerts / Blocklist / Help & Privacy) to FILE")
    args = parser.parse_args(argv)

    if args.demo:
        log_path = Path(__file__).with_name("sample.log")
        print("Scanning sample.log — sample data.")
    elif args.log:
        log_path = Path(args.log)
    else:
        parser.error("Give --demo or --log <path-to-log-file>.")

    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        print(f"Error: could not read log file {log_path}: {exc}", file=sys.stderr)
        return 1
    if not any(ln.strip() for ln in lines):
        print(f"Note: log file is empty: {log_path}")
        print("No lines to scan. That does NOT mean a system is safe.")
        return 0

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

    if args.report:
        try:
            rp = write_report(args.report, alerts, blocklist, stats)
            print(f"HTML report written to: {rp}")
        except OSError as exc:
            print(f"Error: could not write report to {args.report}: {exc}", file=sys.stderr)
            return 1
    try:
        out = write_blocklist(blocklist, args.out)
    except OSError as exc:
        print(f"Error: could not write blocklist to {args.out}: {exc}", file=sys.stderr)
        return 1
    print(f"\nSuggested blocklist written to: {out}")
    print("REMINDER: this is a list only. Review each IP with a human "
          "before blocking anything. It changes no firewall rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
