"""
CodeAlpha Cyber Security Internship - Task 4: Network Intrusion Detection System
Command-Line Interface (CLI) SOC Alert Monitor
"""

import sys
import time
from colorama import init, Fore, Style
from nids_core import IntrusionDetectionEngine
from attack_simulator import simulate_port_scan, simulate_syn_flood, simulate_web_attack

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

init(autoreset=True)

def print_banner():
    banner = f"""
{Fore.CYAN}+=============================================================================+
|   {Fore.RED}[!] CODEALPHA CYBER SECURITY -- NETWORK INTRUSION DETECTION SYSTEM (NIDS) {Fore.CYAN}|
|   {Fore.LIGHTBLACK_EX}Signature & Anomaly SOC Engine | CodeAlpha Internship                    {Fore.CYAN}|
+=============================================================================+{Style.RESET_ALL}
"""
    print(banner)

def alert_printer(alert):
    color = Fore.RED if alert["severity"] == "CRITICAL" else Fore.YELLOW
    print(f"\n{color}[ALERT] [{alert['severity']}] {alert['type']} ({alert['rule_id']}){Style.RESET_ALL}")
    print(f"  Time: {alert['timestamp']} | Offender: {Fore.CYAN}{alert['src_ip']}{Style.RESET_ALL} -> Target: {alert['dst_ip']}:{alert.get('port') or 'ALL'}")
    print(f"  Detail: {alert['message']}")

def main():
    print_banner()
    nids = IntrusionDetectionEngine()
    nids.register_alert_callback(alert_printer)

    print(f"{Fore.GREEN}[*] NIDS Engine Online. Active Detection Rules Loaded.{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[*] Running Automated Security Simulation to Demonstrate Detection Capabilities...\n{Style.RESET_ALL}")

    target = "192.168.1.100"

    # 1. Simulate Port Scan
    print(f"{Fore.LIGHTWHITE_EX}>>> [TEST 1/3] Simulating Port Reconnaissance Scan from 198.51.100.44...{Style.RESET_ALL}")
    simulate_port_scan(target, nids.inspect_packet)
    time.sleep(0.5)

    # 2. Simulate SYN Flood
    print(f"\n{Fore.LIGHTWHITE_EX}>>> [TEST 2/3] Simulating TCP SYN Flood (DoS) Burst from 203.0.113.88...{Style.RESET_ALL}")
    simulate_syn_flood(target, nids.inspect_packet)
    time.sleep(0.5)

    # 3. Simulate Web Exploits
    print(f"\n{Fore.LIGHTWHITE_EX}>>> [TEST 3/3] Simulating Malicious Payloads (SQL Injection & LFI)...{Style.RESET_ALL}")
    simulate_web_attack(target, nids.inspect_packet)
    time.sleep(0.5)

    # Print Summary Report
    stats = nids.stats
    print(f"\n{Fore.CYAN}=========================== NIDS INCIDENT REPORT ==========================={Style.RESET_ALL}")
    print(f"  Total Packets Inspected: {Fore.GREEN}{stats['total_packets']}{Style.RESET_ALL}")
    print(f"  Total Threat Alerts:     {Fore.RED}{stats['total_alerts']}{Style.RESET_ALL}")
    print(f"  Critical Alerts:         {Fore.RED}{stats['CRITICAL']}{Style.RESET_ALL}")
    print(f"  High Severity Alerts:    {Fore.YELLOW}{stats['HIGH']}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}============================================================================{Style.RESET_ALL}\n")

if __name__ == "__main__":
    main()
