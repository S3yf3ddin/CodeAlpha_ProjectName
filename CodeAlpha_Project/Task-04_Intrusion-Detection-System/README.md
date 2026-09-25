# Task 4 - Network Intrusion Detection System (NIDS)

My take on building an IDS for the CodeAlpha internship. It watches network traffic and flags suspicious stuff — port scans, SYN flood attacks, brute-force login attempts, and malicious payloads like SQL injection or XSS. Comes with a built-in attack simulator so you can actually see the detection rules fire without needing to attack anything real.

## How it detects threats

The engine runs two types of detection side by side:

**Anomaly-based (statistical tracking):**
- **SYN Flood / DoS:** If a single IP sends 10+ SYN packets to the same target within 4 seconds, it triggers a CRITICAL alert. Uses a sliding time window per source IP.
- **Port scanning:** If one IP hits 5+ different destination ports within 4 seconds, that's reconnaissance behavior. Flagged as HIGH.
- **Brute-force:** Rapid repeated connections to SSH (22), RDP (3389), or FTP (21) within a 5-second window. Looks like someone running a password list.

**Signature-based (payload regex matching):**
- `SIG-SQLI-001` — catches `UNION SELECT`, `' OR 1=1`, `xp_cmdshell` and similar SQL injection patterns
- `SIG-XSS-002` — catches `<script>`, `onerror=`, `javascript:` payloads
- `SIG-TRAVERSAL-003` — catches `../../`, `/etc/passwd`, `win.ini` path traversal attempts
- `SIG-SHELL-004` — catches `/bin/bash`, `cmd.exe`, `powershell.exe`, `wget http` reverse shell payloads

## The attack simulator

Since you probably don't want to actually fire up `nmap` or `hping3` against real systems for a demo, I included `attack_simulator.py`. It generates packets that look exactly like real attacks — same IP structure, same payloads — and feeds them through the detection engine. Three scenarios:

1. **Port scan** — probes ports 21, 22, 23, 25, 80, 443, 1433, 3306, 3389, 8080 from a single IP
2. **SYN flood** — blasts 16 rapid SYN packets at port 80
3. **Web exploits** — sends SQL injection, path traversal, XSS, and reverse shell payloads

You can trigger these from either the CLI or the web dashboard buttons.

## Files

```
Task-04_Intrusion-Detection-System/
├── nids_core.py          # detection engine (anomaly + signature matching)
├── attack_simulator.py   # generates realistic attack traffic for testing
├── nids_cli.py           # terminal monitor — runs all 3 simulations
├── nids_web.py           # SOC-style web dashboard with live alert feed
├── requirements.txt
└── README.md
```

## Running it

```bash
pip install -r requirements.txt
```

**CLI (runs the full automated test):**
```bash
python nids_cli.py
```
This fires off all three attack simulations back-to-back and prints every alert as it triggers. Ends with a summary report.

**Web dashboard:**
```bash
python nids_web.py
```
Open `http://127.0.0.1:8003` — you get a SOC-style dashboard with live alert counters and a feed. Use the simulation buttons on the right panel to trigger attacks and watch alerts pop in real time via WebSocket.

## Under the hood

The anomaly trackers use Python `defaultdict` with timestamp lists. Every incoming packet gets its source IP checked against the relevant tracker (SYN counter, port set, brute-force counter). Old timestamps outside the sliding window get pruned on each check. It's not as sophisticated as something like Suricata's stateful tracking, but it catches the basic patterns reliably.

Signature matching is straightforward — each rule has a list of regex patterns, and the engine runs them against the combined payload/info field of every packet. First match triggers the alert and moves on to avoid duplicate noise from the same rule.

Thread safety is handled with a simple `threading.Lock` around the alert list since the engine might be fed packets from multiple threads simultaneously.

## What I took away from this

- How real IDS/IPS systems like Snort and Suricata work conceptually — rule engines, preprocessors, alert pipelines
- The tradeoff between signature-based detection (precise but can't catch zero-days) and anomaly-based detection (catches novel attacks but has false positives)
- Why SYN floods work — the TCP three-way handshake gets abused by sending SYNs without completing the connection, exhausting server resources
- How port scanning tools like nmap actually look from the defender's perspective
- Building real-time alerting systems with WebSockets
