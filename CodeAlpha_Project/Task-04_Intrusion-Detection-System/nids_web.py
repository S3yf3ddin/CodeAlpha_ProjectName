"""
CodeAlpha Cyber Security Internship - Task 4: Network Intrusion Detection System
Security Operations Center (SOC) Web Dashboard
Run with: python nids_web.py
"""

import asyncio
import json
from typing import List
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
import uvicorn
from nids_core import IntrusionDetectionEngine
from attack_simulator import simulate_port_scan, simulate_syn_flood, simulate_web_attack

app = FastAPI(title="CodeAlpha NIDS SOC Dashboard")
nids = IntrusionDetectionEngine()
active_sockets: List[WebSocket] = []

@app.on_event("startup")
async def startup_event():
    loop = asyncio.get_event_loop()

    def on_alert(alert):
        if active_sockets:
            msg = json.dumps({"type": "alert", "data": alert, "stats": nids.stats})
            for ws in list(active_sockets):
                try:
                    asyncio.run_coroutine_threadsafe(ws.send_text(msg), loop)
                except Exception:
                    pass

    nids.register_alert_callback(on_alert)

@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_sockets.append(websocket)
    try:
        # Send current alert history and statistics
        await websocket.send_text(json.dumps({
            "type": "init",
            "alerts": nids.alerts[-40:],
            "stats": nids.stats
        }))
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in active_sockets:
            active_sockets.remove(websocket)
    except Exception:
        if websocket in active_sockets:
            active_sockets.remove(websocket)

class SimRequest(BaseModel):
    attack_type: str
    target_ip: str = "192.168.1.100"

@app.post("/api/simulate")
async def simulate_attack_endpoint(req: SimRequest):
    if req.attack_type == "port_scan":
        simulate_port_scan(req.target_ip, nids.inspect_packet)
    elif req.attack_type == "syn_flood":
        simulate_syn_flood(req.target_ip, nids.inspect_packet)
    elif req.attack_type == "web_attack":
        simulate_web_attack(req.target_ip, nids.inspect_packet)
    else:
        return JSONResponse({"error": "Unknown attack type"}, status_code=400)

    return JSONResponse({"status": "Simulation executed", "attack": req.attack_type, "alerts_total": nids.stats["total_alerts"]})

@app.get("/api/alerts")
async def get_alerts():
    return JSONResponse({"alerts": nids.alerts, "stats": nids.stats})

@app.get("/", response_class=HTMLResponse)
async def get_index():
    return HTML_CONTENT

HTML_CONTENT = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CodeAlpha | Network Intrusion Detection System (SOC Dashboard)</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Outfit:wght@400;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-base: #080c14;
            --bg-surface: #0f1624;
            --bg-card: #151f33;
            --border: #1e2c47;
            --accent-cyan: #00f0ff;
            --accent-red: #ef4444;
            --accent-orange: #f97316;
            --accent-yellow: #f59e0b;
            --accent-green: #10b981;
            --text-primary: #f8fafc;
            --text-muted: #94a3b8;
            --font-sans: 'Outfit', sans-serif;
            --font-mono: 'JetBrains Mono', monospace;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            background-color: var(--bg-base);
            color: var(--text-primary);
            font-family: var(--font-sans);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }

        header {
            background: linear-gradient(180deg, rgba(15, 22, 36, 0.98) 0%, rgba(8, 12, 20, 0.9) 100%);
            border-bottom: 1px solid var(--border);
            padding: 16px 32px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            position: sticky;
            top: 0;
            z-index: 100;
            backdrop-filter: blur(10px);
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 14px;
        }

        .badge-logo {
            background: linear-gradient(135deg, #ef4444, #f97316);
            color: #fff;
            font-weight: 800;
            font-size: 14px;
            padding: 8px 12px;
            border-radius: 8px;
            letter-spacing: 0.5px;
            box-shadow: 0 0 20px rgba(239, 68, 68, 0.4);
        }

        .container {
            max-width: 1300px;
            margin: 0 auto;
            padding: 28px 24px;
            flex: 1;
            width: 100%;
            display: grid;
            grid-template-columns: 1fr 360px;
            gap: 24px;
        }

        /* KPI Cards */
        .kpi-row {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            margin-bottom: 24px;
        }

        .kpi-card {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 18px 20px;
            position: relative;
        }

        .kpi-label {
            font-size: 11px;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 6px;
        }

        .kpi-value {
            font-size: 28px;
            font-weight: 800;
            font-family: var(--font-mono);
        }

        /* Live Alert Stream */
        .feed-panel {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 14px;
            display: flex;
            flex-direction: column;
            height: calc(100vh - 250px);
            overflow: hidden;
        }

        .feed-header {
            padding: 16px 20px;
            background: rgba(21, 31, 51, 0.5);
            border-bottom: 1px solid var(--border);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .feed-list {
            flex: 1;
            overflow-y: auto;
            padding: 16px 20px;
        }

        .alert-card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-left: 4px solid var(--accent-cyan);
            border-radius: 10px;
            padding: 14px 18px;
            margin-bottom: 12px;
            animation: slideDown 0.25s ease;
        }

        @keyframes slideDown {
            from { opacity: 0; transform: translateY(-8px); }
            to { opacity: 1; transform: translateY(0); }
        }

        .alert-card.CRITICAL { border-left-color: var(--accent-red); background: rgba(239, 68, 68, 0.05); }
        .alert-card.HIGH { border-left-color: var(--accent-orange); background: rgba(249, 115, 22, 0.05); }
        .alert-card.MEDIUM { border-left-color: var(--accent-yellow); }

        .alert-top {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 8px;
        }

        .alert-badge {
            font-size: 11px;
            font-weight: 700;
            padding: 3px 8px;
            border-radius: 4px;
            font-family: var(--font-mono);
        }

        .badge-CRITICAL { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
        .badge-HIGH { background: rgba(249, 115, 22, 0.2); color: #fb923c; border: 1px solid rgba(249, 115, 22, 0.4); }

        .alert-time {
            font-size: 12px;
            color: var(--text-muted);
            font-family: var(--font-mono);
        }

        .alert-msg {
            font-size: 13px;
            line-height: 1.5;
            color: var(--text-primary);
            margin-bottom: 8px;
        }

        .alert-meta {
            font-family: var(--font-mono);
            font-size: 12px;
            color: var(--text-muted);
            display: flex;
            gap: 16px;
        }

        /* Sidebar Controls */
        .sidebar {
            display: flex;
            flex-direction: column;
            gap: 20px;
        }

        .sidebar-card {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 20px;
        }

        .sim-btn {
            width: 100%;
            background: var(--bg-card);
            border: 1px solid var(--border);
            color: var(--text-primary);
            padding: 12px 16px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            text-align: left;
            margin-bottom: 10px;
            transition: all 0.2s;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .sim-btn:hover {
            border-color: var(--accent-red);
            box-shadow: 0 0 14px rgba(239, 68, 68, 0.25);
            transform: translateX(3px);
        }

        .sim-btn span:last-child {
            font-size: 11px;
            color: var(--accent-orange);
            font-family: var(--font-mono);
        }
    </style>
</head>
<body>
    <header>
        <div class="brand">
            <span class="badge-logo">CODEALPHA SOC</span>
            <div>
                <h1 style="font-size: 16px; font-weight: 700;">Task 4: Network Intrusion Detection System</h1>
                <p style="font-size: 12px; color: var(--text-muted);">Real-Time Threat Detection & Attack Signature Inspection</p>
            </div>
        </div>
        <div style="font-family: var(--font-mono); font-size: 12px; color: var(--accent-green); background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.3); padding: 6px 14px; border-radius: 999px;">
            ● NIDS ACTIVE
        </div>
    </header>

    <div class="container">
        <!-- Main Column -->
        <div>
            <!-- KPI Counters -->
            <div class="kpi-row">
                <div class="kpi-card">
                    <div class="kpi-label">Total Threat Alerts</div>
                    <div class="kpi-value" id="kpiTotalAlerts" style="color: var(--accent-red);">0</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">Critical Incidents</div>
                    <div class="kpi-value" id="kpiCritical" style="color: var(--accent-red);">0</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">High Severity</div>
                    <div class="kpi-value" id="kpiHigh" style="color: var(--accent-orange);">0</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">Packets Inspected</div>
                    <div class="kpi-value" id="kpiPackets" style="color: var(--accent-cyan);">0</div>
                </div>
            </div>

            <!-- Real-Time Alerts Feed -->
            <div class="feed-panel">
                <div class="feed-header">
                    <span style="font-weight: 700; font-size: 14px;">Live Incident Detection Feed</span>
                    <button onclick="clearAlerts()" style="background: transparent; border: 1px solid var(--border); color: var(--text-muted); padding: 4px 10px; border-radius: 6px; font-size: 12px; cursor: pointer;">Clear Feed</button>
                </div>
                <div class="feed-list" id="alertsFeed">
                    <!-- Alerts dynamically inserted here -->
                </div>
            </div>
        </div>

        <!-- Sidebar Column -->
        <div class="sidebar">
            <div class="sidebar-card">
                <h3 style="font-size: 15px; margin-bottom: 8px;">Attack Simulation Center</h3>
                <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 16px;">
                    Test the NIDS rule engine and trigger simulated cyber attacks for video demonstration:
                </p>

                <button class="sim-btn" onclick="triggerSimulation('port_scan')">
                    <span>Reconnaissance Port Scan</span>
                    <span>Probes 10 Ports</span>
                </button>
                <button class="sim-btn" onclick="triggerSimulation('syn_flood')">
                    <span>TCP SYN Flood (DoS)</span>
                    <span>16 SYN Bursts</span>
                </button>
                <button class="sim-btn" onclick="triggerSimulation('web_attack')">
                    <span>Web Injection (SQLi & XSS)</span>
                    <span>Malicious Payloads</span>
                </button>
            </div>

            <div class="sidebar-card">
                <h3 style="font-size: 15px; margin-bottom: 10px;">Active NIDS Detection Rules</h3>
                <div style="font-size: 12px; line-height: 1.8; color: var(--text-muted);">
                    <div>• <strong>ANOM-SYN-FLOOD:</strong> SYN Burst > 10 / 4s</div>
                    <div>• <strong>ANOM-PORT-SCAN:</strong> Probed Ports > 5 / 4s</div>
                    <div>• <strong>SIG-SQLI-001:</strong> SQL Injection Regex Signatures</div>
                    <div>• <strong>SIG-XSS-002:</strong> Script & Event Handler Injection</div>
                    <div>• <strong>SIG-TRAVERSAL-003:</strong> Path Traversal & LFI</div>
                    <div>• <strong>SIG-SHELL-004:</strong> Reverse Shell & Binaries</div>
                </div>
            </div>
        </div>
    </div>

    <script>
        let ws;

        function connectWS() {
            const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
            ws = new WebSocket(`${proto}//${location.host}/ws`);

            ws.onmessage = (event) => {
                const msg = JSON.parse(event.data);
                if (msg.type === 'init') {
                    if (msg.alerts) msg.alerts.forEach(renderAlert);
                    if (msg.stats) updateStats(msg.stats);
                } else if (msg.type === 'alert') {
                    renderAlert(msg.data);
                    if (msg.stats) updateStats(msg.stats);
                }
            };

            ws.onclose = () => {
                setTimeout(connectWS, 2000);
            };
        }

        function renderAlert(a) {
            const feed = document.getElementById('alertsFeed');
            const card = document.createElement('div');
            card.className = `alert-card ${a.severity}`;

            card.innerHTML = `
                <div class="alert-top">
                    <div style="display: flex; align-items: center; gap: 8px;">
                        <span class="alert-badge badge-${a.severity}">${a.severity}</span>
                        <strong style="font-size: 13px;">${escapeHtml(a.type)}</strong>
                        <span style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono);">[${a.rule_id}]</span>
                    </div>
                    <span class="alert-time">${a.timestamp}</span>
                </div>
                <div class="alert-msg">${escapeHtml(a.message)}</div>
                <div class="alert-meta">
                    <span>SRC: <span style="color: var(--accent-cyan);">${a.src_ip}</span></span>
                    <span>DST: ${a.dst_ip}${a.port ? ':' + a.port : ''}</span>
                </div>
            `;

            feed.insertBefore(card, feed.firstChild);
        }

        function updateStats(stats) {
            document.getElementById('kpiTotalAlerts').innerText = stats.total_alerts || 0;
            document.getElementById('kpiCritical').innerText = stats.CRITICAL || 0;
            document.getElementById('kpiHigh').innerText = stats.HIGH || 0;
            document.getElementById('kpiPackets').innerText = stats.total_packets || 0;
        }

        async function triggerSimulation(attackType) {
            await fetch('/api/simulate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ attack_type: attackType, target_ip: '192.168.1.100' })
            });
        }

        function clearAlerts() {
            document.getElementById('alertsFeed').innerHTML = '';
        }

        function escapeHtml(str) {
            return (str || '').replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        }

        window.onload = connectWS;
    </script>
</body>
</html>
"""

if __name__ == "__main__":
    print("[*] Launching CodeAlpha NIDS SOC Dashboard on http://127.0.0.1:8003 ...")
    uvicorn.run("nids_web:app", host="127.0.0.1", port=8003, reload=False)
