# CodeAlpha Cyber Security Internship

My completed projects for the CodeAlpha cyber security internship. I went ahead and did all 4 tasks (they only require 2-3, but I wanted the practice). Each project has a terminal CLI version and a web dashboard you can open in your browser.

## Projects

| # | Project | What it does | Run it |
|---|---------|-------------|--------|
| 1 | [Network Sniffer](./Task-01_Network-Sniffer/) | Captures and analyzes network packets — IPs, ports, protocols, hex payloads | `python sniffer_cli.py` or `sniffer_web.py` → `:8000` |
| 2 | [Phishing Awareness](./Task-02_Phishing-Awareness-Platform/) | Interactive phishing email quiz + URL threat analyzer | `python app.py` → `:8001` |
| 3 | [Vulnerability Scanner](./Task-03_Vulnerability-Scanner/) | Port scanner, web header audit, and source code security review | `python scanner_cli.py` or `scanner_web.py` → `:8002` |
| 4 | [Intrusion Detection](./Task-04_Intrusion-Detection-System/) | Detects port scans, DoS attacks, SQLi/XSS in traffic with built-in attack sim | `python nids_cli.py` or `nids_web.py` → `:8003` |

## Quick start

Everything runs on Python 3.10+ with a few pip packages. Each task folder has its own `requirements.txt`, but honestly they all share the same deps so you can just:

```bash
pip install scapy fastapi uvicorn colorama requests pydantic
```

Then `cd` into whichever task folder and run the scripts. Or use the launcher:

```bash
python launcher.py
```

It gives you a menu to pick which tool to run.

## Folder layout

```
├── launcher.py                              # interactive menu for all projects
├── README.md
├── Task-01_Network-Sniffer/
│   ├── sniffer_core.py                      # packet capture engine
│   ├── sniffer_cli.py                       # terminal interface
│   ├── sniffer_web.py                       # web dashboard (port 8000)
│   └── ...
├── Task-02_Phishing-Awareness-Platform/
│   ├── app.py                               # web app (port 8001)
│   ├── phishing_detector.py                 # URL analyzer + scenarios
│   └── ...
├── Task-03_Vulnerability-Scanner/
│   ├── scanner_core.py                      # port/header/code scanner
│   ├── scanner_cli.py                       # CLI tool
│   ├── scanner_web.py                       # web dashboard (port 8002)
│   └── ...
└── Task-04_Intrusion-Detection-System/
    ├── nids_core.py                         # IDS detection engine
    ├── attack_simulator.py                  # safe attack generator
    ├── nids_cli.py                          # terminal monitor
    ├── nids_web.py                          # SOC dashboard (port 8003)
    └── ...
```

## Uploading to GitHub

CodeAlpha wants separate repos named `CodeAlpha_ProjectName`. For each task:

```bash
cd Task-01_Network-Sniffer
git init && git add . && git commit -m "task 1 - network sniffer"
git remote add origin https://github.com/YOUR_USERNAME/CodeAlpha_NetworkSniffer.git
git push -u origin main
```

Same deal for the other three — `CodeAlpha_PhishingAwareness`, `CodeAlpha_VulnerabilityScanner`, `CodeAlpha_IntrusionDetection`.

Or just push the whole thing as one repo if you prefer.

## Submission checklist

- [x] Complete at least 2 out of 4 tasks
- [ ] Upload source code to GitHub with `CodeAlpha_` prefix
- [ ] Record a short video walkthrough and post on LinkedIn tagging @CodeAlpha
- [ ] Submit through the official CodeAlpha form
