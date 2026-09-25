"""
CodeAlpha Cyber Security Internship - Task 4: Network Intrusion Detection System (NIDS)
Signature and anomaly-based intrusion detection engine
"""

import time
import datetime
import threading
from collections import defaultdict
from typing import Dict, Any, List, Callable, Optional

# Signature patterns for payload inspection
SIGNATURE_RULES = [
    {
        "id": "SIG-SQLI-001",
        "name": "SQL Injection Attempt",
        "severity": "CRITICAL",
        "patterns": [r"(?i)union\s+select", r"(?i)'\s*or\s+1\s*=\s*1", r"(?i)--\s*$", r"(?i)xp_cmdshell"],
        "desc": "Malicious SQL syntax detected in payload designed to bypass authentication or extract database records."
    },
    {
        "id": "SIG-XSS-002",
        "name": "Cross-Site Scripting (XSS) Probe",
        "severity": "HIGH",
        "patterns": [r"(?i)<script>", r"(?i)onerror\s*=", r"(?i)onload\s*=", r"(?i)javascript:"],
        "desc": "Unsanitized client-side script tag or event handler injected into request payload."
    },
    {
        "id": "SIG-TRAVERSAL-003",
        "name": "Directory Traversal / LFI Attempt",
        "severity": "HIGH",
        "patterns": [r"\.\./\.\./", r"(?i)/etc/passwd", r"(?i)boot\.ini", r"(?i)win\.ini", r"(?i)/windows/system32"],
        "desc": "Path traversal sequence attempting unauthorized access to operating system sensitive files."
    },
    {
        "id": "SIG-SHELL-004",
        "name": "Remote Command Execution (RCE) Probe",
        "severity": "CRITICAL",
        "patterns": [r"(?i)/bin/sh", r"(?i)/bin/bash", r"(?i)cmd\.exe", r"(?i)powershell\.exe", r"(?i)wget\s+http"],
        "desc": "Attempted invocation of system shells or arbitrary code execution binaries."
    }
]

class IntrusionDetectionEngine:
    """
    Hybrid rule-based and anomaly-based Network Intrusion Detection System.
    """

    def __init__(self, syn_threshold: int = 10, port_scan_threshold: int = 5, window_seconds: float = 4.0):
        self.syn_threshold = syn_threshold
        self.port_scan_threshold = port_scan_threshold
        self.window_seconds = window_seconds

        # Anomaly tracking windows: ip -> list of timestamps
        self.syn_tracker = defaultdict(list)
        self.port_scan_tracker = defaultdict(lambda: {"ports": set(), "timestamps": []})
        self.brute_force_tracker = defaultdict(list)

        self.alerts: List[Dict[str, Any]] = []
        self.alert_callbacks: List[Callable[[Dict[str, Any]], None]] = []
        self.is_running = False
        self.stats = {
            "total_packets": 0,
            "total_alerts": 0,
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0
        }
        self.lock = threading.Lock()

    def register_alert_callback(self, cb: Callable[[Dict[str, Any]], None]):
        self.alert_callbacks.append(cb)

    def _trigger_alert(self, alert_type: str, severity: str, src_ip: str, dst_ip: str, port: Optional[int], message: str, rule_id: str):
        with self.lock:
            alert = {
                "id": len(self.alerts) + 1,
                "timestamp": datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3],
                "type": alert_type,
                "severity": severity,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "port": port,
                "message": message,
                "rule_id": rule_id
            }
            self.alerts.append(alert)
            self.stats["total_alerts"] += 1
            if severity in self.stats:
                self.stats[severity] += 1

        for cb in self.alert_callbacks:
            try:
                cb(alert)
            except Exception:
                pass

    def inspect_packet(self, packet: Dict[str, Any]):
        """Analyze an individual network packet against all detection modules."""
        self.stats["total_packets"] += 1
        now = time.time()
        src_ip = packet.get("src_ip", "0.0.0.0")
        dst_ip = packet.get("dst_ip", "0.0.0.0")
        dst_port = packet.get("dst_port")
        proto = packet.get("protocol", "OTHER")
        info = packet.get("info", "")
        payload = packet.get("payload_preview", "") + " " + info

        # 1. Signature Inspection on Payload
        import re
        for rule in SIGNATURE_RULES:
            for pat in rule["patterns"]:
                if re.search(pat, payload):
                    self._trigger_alert(
                        alert_type=rule["name"],
                        severity=rule["severity"],
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        port=dst_port,
                        message=f"{rule['desc']} Pattern matched: '{pat}'",
                        rule_id=rule["id"]
                    )
                    break

        # 2. SYN Flood / DoS Detection
        if proto == "TCP" and "[SYN]" in info:
            timestamps = self.syn_tracker[src_ip]
            timestamps.append(now)
            # Prune older than window
            self.syn_tracker[src_ip] = [t for t in timestamps if now - t <= self.window_seconds]
            if len(self.syn_tracker[src_ip]) >= self.syn_threshold:
                self._trigger_alert(
                    alert_type="SYN Flood / DoS Anomaly",
                    severity="CRITICAL",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    port=dst_port,
                    message=f"Excessive TCP SYN requests: {len(self.syn_tracker[src_ip])} packets in {self.window_seconds}s.",
                    rule_id="ANOM-SYN-FLOOD"
                )
                self.syn_tracker[src_ip].clear()

        # 3. Port Scan / Reconnaissance Detection
        if dst_port:
            entry = self.port_scan_tracker[src_ip]
            entry["ports"].add(dst_port)
            entry["timestamps"].append(now)
            valid_times = [t for t in entry["timestamps"] if now - t <= self.window_seconds]
            entry["timestamps"] = valid_times
            if not valid_times:
                entry["ports"].clear()

            if len(entry["ports"]) >= self.port_scan_threshold:
                self._trigger_alert(
                    alert_type="Reconnaissance Port Scan",
                    severity="HIGH",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    port=dst_port,
                    message=f"Host probed {len(entry['ports'])} unique ports within {self.window_seconds}s.",
                    rule_id="ANOM-PORT-SCAN"
                )
                entry["ports"].clear()

        # 4. Brute-Force Detection on Administrative Ports (SSH 22, RDP 3389, FTP 21)
        if dst_port in [21, 22, 3389]:
            bf_list = self.brute_force_tracker[(src_ip, dst_port)]
            bf_list.append(now)
            self.brute_force_tracker[(src_ip, dst_port)] = [t for t in bf_list if now - t <= 5.0]
            if len(self.brute_force_tracker[(src_ip, dst_port)]) >= 6:
                self._trigger_alert(
                    alert_type="Authentication Brute-Force",
                    severity="HIGH",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    port=dst_port,
                    message=f"Rapid connection burst targeting port {dst_port} indicates potential brute-force.",
                    rule_id="ANOM-BRUTE-FORCE"
                )
                self.brute_force_tracker[(src_ip, dst_port)].clear()
