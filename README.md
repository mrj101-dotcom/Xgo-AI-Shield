# Garland AI Shield — AI Intrusion Guard

**Price: US$49 one-off — By Joel Garland — Garland AI**

A small, honest security monitor for a small business or a hobby site.
It reads a log file, flags suspicious patterns, and writes a suggested
blocklist for a human to review.

## What it does

- Scans a text log file line by line
- Flags repeated failed logins from one IP
- Flags rapid requests (many requests from one IP in one minute)
- Flags known bad patterns: SQL-injection strings, path-traversal
  probes, admin-endpoint probes, unusual privileged API calls
- Flags prompt-injection strings in inputs — e.g. "ignore all previous
  instructions" or "reveal your system prompt" sent to an AI feature
- Scores each event and prints a plain-English alert
- Writes a suggested blocklist file of suspicious IPs

## What it does NOT do — read this first

- **It does NOT stop all hacking, and it does NOT stop all AI attacks.**
  No tool can honestly promise that.
- **It changes NO firewall, router, or server rules.** The blocklist
  it writes is a list only. A human must review each IP before
  blocking anything — a wrong block can lock out a real customer,
  a shared office, or a VPN.
- It does NOT scan networks, attack anything, or bypass anything.
- It does NOT replace a firewall, a WAF, an audit, or a professional
  security review.
- No alerts does NOT mean a system is safe. It only means nothing
  in that log matched these patterns.
- Demo / educational only. Test it on sample data first, then on a
  copy of a real log — never on your only copy.

## Setup in 5 steps

1. You need Python 3.8 or newer. No extra packages to install —
   standard library only, no network access, no API key needed.
2. Unzip this pack into a folder.
3. Open a terminal in that folder.
4. Run the demo (see below) and check the output makes sense.
5. Only then point it at a copy of a real log file.

## Run the demo

```
python3 ai_shield.py --demo
```

This runs on the included `sample.log` — 20 made-up lines, 10 normal
and 10 suspicious — and writes `blocklist.txt` in the same folder.

## Point it at a real log

```
python3 ai_shield.py --log /path/to/your.log
python3 ai_shield.py --log /path/to/your.log --out my-blocklist.txt
python3 ai_shield.py --log /path/to/your.log --config config.example.json
```

Copy the log first; do not run it on your only copy. Review the
alerts and the blocklist yourself before acting on any IP.

## Tuning the thresholds

Edit a copy of `config.example.json`:

| Setting | Default | Meaning |
|---|---|---|
| `failed_login_threshold` | 5 | Failed logins from one IP before a summary alert |
| `requests_per_minute_threshold` | 30 | Requests from one IP in one minute before a summary alert |
| `score_alert_threshold` | 5 | Score at or above this prints an alert |
| `score_block_threshold` | 8 | Score at or above this suggests the IP for the blocklist |

Lower thresholds = more alerts (and more false alarms). Higher
thresholds = fewer alerts (and more things missed). There is no
perfect setting; watch it for a week on your own logs before
trusting it.

## Files in this pack

| File | What it is |
|---|---|
| `ai_shield.py` | The monitor (Python, standard library only) |
| `sample.log` | 20 lines of made-up sample data for the demo |
| `config.example.json` | Example thresholds — copy and edit, no real keys |
| `GUARDRAILS.md` | Short guide on AI guardrails |
| `README.md` | This file |

## Limits and honest notes

- Pattern matching catches known strings, not new or clever attacks.
- An attacker can change their IP, slow down, or reword an attack.
- Logs can be incomplete, rotated, or tampered with.
- If you handle real customer data or money, get a professional
  security review and a proper firewall / WAF — this pack is not
  a substitute.
- No guarantee of safety, sales, income, or results. Buyers must
  test everything with sample data first.
- For the buyer's own business use. Buyers may use it in their own
  business, but may not resell this pack itself as their own work.
- No AI API keys, hosting, or accounts are included.
