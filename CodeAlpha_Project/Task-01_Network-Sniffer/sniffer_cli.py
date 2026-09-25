"""
CodeAlpha Cyber Security Internship - Task 1: Basic Network Sniffer
Command-Line Interface (CLI) Runner
"""

import sys
import time
import argparse
import signal
from colorama import init, Fore, Style
from sniffer_core import PacketSnifferEngine

# Ensure UTF-8 output on Windows terminal
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

init(autoreset=True)

PROTO_COLORS = {
    "TCP": Fore.GREEN,
    "UDP": Fore.BLUE,
    "ICMP": Fore.YELLOW,
    "DNS": Fore.CYAN,
    "HTTP": Fore.MAGENTA,
    "HTTPS": Fore.LIGHTMAGENTA_EX,
    "Other": Fore.WHITE
}

def print_banner():
    banner = f"""
{Fore.CYAN}+=============================================================================+
|   {Fore.YELLOW}[*] CODEALPHA CYBER SECURITY INTERNSHIP -- BASIC NETWORK SNIFFER{Fore.CYAN}          |
|   {Fore.LIGHTBLACK_EX}Packet Inspection & Protocol Analyzer | CodeAlpha Internship              {Fore.CYAN}|
+=============================================================================+{Style.RESET_ALL}
"""
    print(banner)

def main():
    parser = argparse.ArgumentParser(description="CodeAlpha Basic Network Sniffer CLI")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("-p", "--protocol", type=str, default="", help="Filter by protocol (TCP, UDP, ICMP, DNS, HTTP, HTTPS)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Display full payload hex dump")
    parser.add_argument("-i", "--iface", type=str, default="", help="Network interface to bind")
    args = parser.parse_args()

    print_banner()

    engine = PacketSnifferEngine(interface=args.iface if args.iface else None)
    filter_proto = args.protocol.upper() if args.protocol else None

    print(f"{Fore.GREEN}[*] Engine Initialized:{Style.RESET_ALL} Operating Mode: {Fore.YELLOW}{engine.mode}")
    if filter_proto:
        print(f"{Fore.CYAN}[*] Active Filter:{Style.RESET_ALL} Protocol == {filter_proto}")
    print(f"{Fore.LIGHTBLACK_EX}[*] Press Ctrl+C at any time to stop sniffing and view analysis report.\n{Style.RESET_ALL}")

    # Header row
    print(f"{Fore.LIGHTWHITE_EX}{'NO.':<6} {'TIME':<12} {'SRC IP:PORT':<24} {'DST IP:PORT':<24} {'PROTO':<8} {'LEN':<6} {'INFO'}")
    print(Fore.LIGHTBLACK_EX + "-" * 105)

    displayed_count = 0

    def packet_printer(pkt):
        nonlocal displayed_count
        proto = pkt.get("protocol", "Other")

        if filter_proto and proto.upper() != filter_proto:
            return

        displayed_count += 1
        color = PROTO_COLORS.get(proto, Fore.WHITE)

        src_str = f"{pkt['src_ip']}" + (f":{pkt['src_port']}" if pkt['src_port'] else "")
        dst_str = f"{pkt['dst_ip']}" + (f":{pkt['dst_port']}" if pkt['dst_port'] else "")

        print(
            f"{displayed_count:<6} "
            f"{pkt['timestamp']:<12} "
            f"{src_str:<24} "
            f"{dst_str:<24} "
            f"{color}{proto:<8}{Style.RESET_ALL} "
            f"{pkt['length']:<6} "
            f"{pkt['info']}"
        )

        if args.verbose and pkt.get("payload_hex"):
            print(f"\n{Fore.LIGHTBLACK_EX}--- Payload Hex Dump ({pkt['raw_len']} bytes) ---")
            print(Fore.LIGHTYELLOW_EX + pkt['payload_hex'])
            print(Fore.LIGHTBLACK_EX + "-------------------------------------------\n" + Style.RESET_ALL)

    engine.register_callback(packet_printer)
    engine.start(count=args.count)

    def signal_handler(sig, frame):
        engine.stop()
        print(f"\n\n{Fore.YELLOW}[!] Sniffing stopped by user.{Style.RESET_ALL}")
        print_summary(engine)
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    try:
        while engine.is_running:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        print_summary(engine)

def print_summary(engine):
    stats = engine.stats
    total = stats.get("total", 0)
    print(f"\n{Fore.CYAN}======================= TRAFFIC SUMMARY REPORT ======================={Style.RESET_ALL}")
    print(f"  Total Packets Captured: {Fore.GREEN}{total}{Style.RESET_ALL}")
    print(f"  Total Volume Processed: {Fore.GREEN}{stats.get('total_bytes', 0):,} bytes{Style.RESET_ALL}")
    print(f"{Fore.LIGHTBLACK_EX}  -------------------------------------------------------------{Style.RESET_ALL}")
    for proto in ["HTTPS", "HTTP", "DNS", "TCP", "UDP", "ICMP", "Other"]:
        count = stats.get(proto, 0)
        percentage = (count / total * 100) if total > 0 else 0
        bar = "#" * int(percentage / 4)
        proto_color = PROTO_COLORS.get(proto, Fore.WHITE)
        print(f"  {proto_color}{proto:<8}{Style.RESET_ALL}: {count:<6} ({percentage:5.1f}%)  {Fore.LIGHTBLACK_EX}{bar}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}======================================================================{Style.RESET_ALL}\n")

if __name__ == "__main__":
    main()
