# Task 1 - Basic Network Sniffer

A network packet sniffer I built with Python for my CodeAlpha Cyber Security internship. It captures live traffic from your network interface, breaks down the packets by protocol layers, and shows you exactly what's flowing through the wire.

## What it does

- Sniffs TCP, UDP, ICMP, DNS, HTTP, and HTTPS packets in real time
- Pulls out source/destination IPs, ports, protocol types, flags, and sequence numbers
- Dumps raw payloads in hex + ASCII format (like Wireshark's hex view)
- Works in two modes:
  - **Live mode** using Scapy for actual hardware capture
  - **Simulation mode** if you don't have Npcap or admin privileges — generates realistic traffic so you can still demo everything
- Has a CLI tool with colored output and a web dashboard with live charts

## Project files

```
Task-01_Network-Sniffer/
├── sniffer_core.py      # packet capture engine + protocol parser
├── sniffer_cli.py       # terminal interface with colored output
├── sniffer_web.py       # FastAPI web dashboard (real-time via WebSocket)
├── requirements.txt
└── README.md
```

## Setup

```bash
pip install -r requirements.txt
```

On Windows, if you want actual live capture (not simulation), install [Npcap](https://nmap.org/npcap/) and run as administrator. Without it, the tool falls back to simulation automatically.

## How to run

**Terminal mode:**
```bash
python sniffer_cli.py                    # capture continuously
python sniffer_cli.py --count 20         # capture 20 packets then stop
python sniffer_cli.py --protocol DNS     # only show DNS packets
python sniffer_cli.py --verbose          # include hex payload dumps
```

Hit `Ctrl+C` to stop — it prints a summary breakdown of protocols captured.

**Web dashboard:**
```bash
python sniffer_web.py
```
Then open `http://127.0.0.1:8000` in your browser. Packets stream in real time, you can filter by protocol/IP, and click any packet to see the full hex dump.

## How it works (briefly)

The core engine (`sniffer_core.py`) tries to use Scapy's `sniff()` function first. If that fails (no Npcap, no admin, etc.), it switches to generating realistic packet data that matches what real traffic looks like — same structure, same fields, same protocols. Either way, the CLI and web frontends don't care which mode is active, they just display whatever the engine sends them.

Protocol detection works by checking IP header protocol numbers and well-known port mappings:
- Port 53 → DNS
- Port 80 → HTTP
- Port 443 → HTTPS
- Protocol 1 → ICMP

The web dashboard uses FastAPI with WebSocket connections so packets appear instantly without polling.

## Things I learned

- How the TCP/IP stack works at the packet level (headers, flags, sequence numbers)
- The difference between connection-oriented (TCP) vs connectionless (UDP) protocols
- How DNS resolution actually looks on the wire
- Working with raw sockets and the Scapy library
- Building real-time data feeds with WebSockets

## Note

Only use packet sniffers on networks you own or have permission to test. This was built purely for educational purposes.
