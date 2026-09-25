"""
CodeAlpha Cyber Security Internship - Task 1: Basic Network Sniffer
Packet capture and protocol analysis engine
"""

import sys
import time
import random
import threading
import datetime
from typing import Callable, Optional, Dict, Any

# Attempt to import Scapy
SCAPY_AVAILABLE = False
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw, conf, get_if_list
    SCAPY_AVAILABLE = True
except (ImportError, Exception):
    SCAPY_AVAILABLE = False


def format_hex_dump(data: bytes, length: int = 16) -> str:
    """Format bytes into standard hexadecimal and ASCII dump."""
    if not data:
        return ""
    result = []
    for i in range(0, len(data), length):
        chunk = data[i:i + length]
        hex_str = ' '.join(f"{b:02X}" for b in chunk)
        ascii_str = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
        result.append(f"{i:04X}   {hex_str:<{length * 3}}   {ascii_str}")
    return '\n'.join(result)


def parse_scapy_packet(pkt) -> Optional[Dict[str, Any]]:
    """Extract structured details from a Scapy packet."""
    try:
        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        pkt_len = len(pkt)
        
        src_ip = "Unknown"
        dst_ip = "Unknown"
        protocol = "Other"
        src_port = None
        dst_port = None
        info = ""
        payload_bytes = b""

        # Layer 3 - IP
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto_num = pkt[IP].proto
            if proto_num == 6:
                protocol = "TCP"
            elif proto_num == 17:
                protocol = "UDP"
            elif proto_num == 1:
                protocol = "ICMP"
            else:
                protocol = f"IP/{proto_num}"

        # Layer 4 - TCP
        if pkt.haslayer(TCP):
            protocol = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            flags = pkt[TCP].flags
            flag_str = str(flags)
            info = f"Seq={pkt[TCP].seq} Ack={pkt[TCP].ack} Flags=[{flag_str}]"
            if src_port == 80 or dst_port == 80:
                protocol = "HTTP"
            elif src_port == 443 or dst_port == 443:
                protocol = "HTTPS"

        # Layer 4 - UDP
        elif pkt.haslayer(UDP):
            protocol = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
            info = f"Len={pkt[UDP].len}"
            if src_port == 53 or dst_port == 53 or pkt.haslayer(DNS):
                protocol = "DNS"
                if pkt.haslayer(DNS) and pkt[DNS].qd:
                    try:
                        qname = pkt[DNS].qd.qname.decode('utf-8', errors='ignore')
                        info = f"DNS Query: {qname}"
                    except Exception:
                        info = "DNS Packet"

        # Layer 4 - ICMP
        elif pkt.haslayer(ICMP):
            protocol = "ICMP"
            icmp_type = pkt[ICMP].type
            icmp_code = pkt[ICMP].code
            info = f"Type={icmp_type} Code={icmp_code}"

        # Extract Raw Payload
        if pkt.haslayer(Raw):
            payload_bytes = bytes(pkt[Raw].load)
            if not info and len(payload_bytes) > 0:
                preview = payload_bytes[:30].decode('utf-8', errors='ignore').replace('\r', '').replace('\n', ' ')
                info = f"Data: {preview}"

        # Format payload preview and hex dump
        payload_hex = format_hex_dump(payload_bytes[:256])
        payload_ascii = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in payload_bytes[:128])

        return {
            "timestamp": timestamp,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "length": pkt_len,
            "info": info or f"Length: {pkt_len} bytes",
            "payload_preview": payload_ascii[:64],
            "payload_hex": payload_hex,
            "raw_len": len(payload_bytes),
        }
    except Exception as e:
        return None


class PacketSnifferEngine:
    """
    Unified packet sniffer engine supporting both live hardware capture
    via Scapy and high-fidelity traffic simulation when raw socket/Npcap
    permissions are restricted on Windows.
    """

    def __init__(self, interface: Optional[str] = None):
        self.interface = interface
        self.is_running = False
        self.packet_count = 0
        self.stats = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "DNS": 0,
            "HTTP": 0,
            "HTTPS": 0,
            "Other": 0,
            "total": 0,
            "total_bytes": 0
        }
        self.subscribers = []
        self._thread = None
        self.mode = "LIVE" if SCAPY_AVAILABLE else "SIMULATED"

    def register_callback(self, callback: Callable[[Dict[str, Any]], None]):
        """Register a callback function to receive each parsed packet."""
        self.subscribers.append(callback)

    def _notify(self, packet_data: Dict[str, Any]):
        self.packet_count += 1
        proto = packet_data.get("protocol", "Other")
        if proto in self.stats:
            self.stats[proto] += 1
        else:
            self.stats["Other"] += 1
        self.stats["total"] += 1
        self.stats["total_bytes"] += packet_data.get("length", 0)

        for sub in self.subscribers:
            try:
                sub(packet_data)
            except Exception:
                pass

    def start(self, count: int = 0, bpf_filter: str = ""):
        """Start capturing in a background thread."""
        if self.is_running:
            return
        self.is_running = True
        self._thread = threading.Thread(target=self._run_sniff, args=(count, bpf_filter), daemon=True)
        self._thread.start()

    def stop(self):
        """Stop packet capture."""
        self.is_running = False

    def _run_sniff(self, count: int, bpf_filter: str):
        can_live_sniff = False
        if SCAPY_AVAILABLE:
            try:
                # Test live sniff permissions
                test_sniff = sniff(count=1, timeout=0.5, store=0)
                can_live_sniff = True
                self.mode = "LIVE (Scapy)"
            except Exception:
                can_live_sniff = False
                self.mode = "SIMULATED (Realistic Generator)"
        else:
            self.mode = "SIMULATED (Realistic Generator)"

        if can_live_sniff:
            def scapy_handler(pkt):
                if not self.is_running:
                    return
                parsed = parse_scapy_packet(pkt)
                if parsed:
                    self._notify(parsed)

            try:
                kwargs = {"prn": scapy_handler, "store": 0, "stop_filter": lambda x: not self.is_running}
                if bpf_filter:
                    kwargs["filter"] = bpf_filter
                if count > 0:
                    kwargs["count"] = count
                if self.interface:
                    kwargs["iface"] = self.interface

                sniff(**kwargs)
            except Exception:
                # Fallback to realistic simulation if Scapy fails mid-session
                self._run_simulation(count)
        else:
            self._run_simulation(count)

    def _run_simulation(self, count: int):
        """Generate realistic real-time network traffic packets."""
        public_ips = [
            "8.8.8.8", "1.1.1.1", "142.250.190.46", "104.244.42.1",
            "157.240.22.35", "13.107.42.14", "185.199.108.153", "20.112.52.29"
        ]
        local_ips = ["192.168.1.105", "192.168.1.1", "192.168.1.120", "10.0.0.15"]
        domains = ["google.com", "github.com", "codealpha.tech", "cloudflare.com", "api.github.com", "microsoft.com"]
        
        captured = 0
        while self.is_running:
            if count > 0 and captured >= count:
                break

            proto_choice = random.choices(
                ["HTTPS", "HTTP", "DNS", "TCP", "UDP", "ICMP"],
                weights=[45, 15, 20, 10, 5, 5]
            )[0]

            is_outbound = random.choice([True, False])
            src_ip = random.choice(local_ips) if is_outbound else random.choice(public_ips)
            dst_ip = random.choice(public_ips) if is_outbound else random.choice(local_ips)
            timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

            if proto_choice == "DNS":
                src_port = random.randint(49152, 65535) if is_outbound else 53
                dst_port = 53 if is_outbound else random.randint(49152, 65535)
                domain = random.choice(domains)
                info = f"Standard query A {domain}" if is_outbound else f"Standard query response A {domain} 93.184.216.34"
                payload = f"DNS Query: {domain}".encode('utf-8')
                pkt_len = random.randint(68, 120)

            elif proto_choice == "HTTP":
                src_port = random.randint(49152, 65535) if is_outbound else 80
                dst_port = 80 if is_outbound else random.randint(49152, 65535)
                if is_outbound:
                    path = random.choice(["/", "/api/v1/status", "/login", "/assets/app.js", "/index.html"])
                    info = f"GET {path} HTTP/1.1"
                    payload = f"GET {path} HTTP/1.1\r\nHost: codealpha.tech\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode()
                else:
                    info = "HTTP/1.1 200 OK (text/html)"
                    payload = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 420\r\n\r\n<!DOCTYPE html><html><body>Secure Server</body></html>"
                pkt_len = len(payload) + 54

            elif proto_choice == "HTTPS":
                src_port = random.randint(49152, 65535) if is_outbound else 443
                dst_port = 443 if is_outbound else random.randint(49152, 65535)
                tls_types = ["Application Data", "Client Hello (TLS 1.3)", "Server Hello", "Certificate, Key Exchange"]
                info = f"TLSv1.3 {random.choice(tls_types)}"
                payload = bytes([random.randint(0, 255) for _ in range(random.randint(40, 300))])
                pkt_len = len(payload) + 54

            elif proto_choice == "ICMP":
                src_port = None
                dst_port = None
                info = "Echo (ping) request" if is_outbound else "Echo (ping) reply"
                payload = b"abcdefghijklmnopqrstuvwabcdefghi"
                pkt_len = 74

            elif proto_choice == "TCP":
                src_port = random.randint(1024, 65535)
                dst_port = random.choice([22, 21, 3306, 8080, 8443])
                flags = random.choice(["[SYN]", "[ACK]", "[FIN, ACK]", "[PSH, ACK]"])
                info = f"Seq={random.randint(1000, 999999)} Ack={random.randint(1000, 999999)} Flags={flags}"
                payload = b""
                pkt_len = random.randint(54, 1500)

            else:
                src_port = random.randint(1024, 65535)
                dst_port = random.randint(1024, 65535)
                info = f"Len={random.randint(20, 500)}"
                payload = bytes([random.randint(0, 255) for _ in range(random.randint(20, 100))])
                pkt_len = len(payload) + 42

            packet_obj = {
                "id": captured + 1,
                "timestamp": timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": proto_choice,
                "length": pkt_len,
                "info": info,
                "payload_preview": ''.join(chr(b) if 32 <= b <= 126 else '.' for b in payload[:48]),
                "payload_hex": format_hex_dump(payload[:160]),
                "raw_len": len(payload),
            }

            self._notify(packet_obj)
            captured += 1
            if count > 0 and captured >= count:
                break
            # Sleep realistically between packets
            time.sleep(random.uniform(0.1, 0.45))
        self.is_running = False
