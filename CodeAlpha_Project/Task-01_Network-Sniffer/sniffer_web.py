"""
CodeAlpha Cyber Security Internship - Task 1: Basic Network Sniffer
Interactive Web Dashboard & Real-Time Protocol Analyzer
Run with: python sniffer_web.py
"""

import asyncio
import json
from typing import List
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
import uvicorn
from sniffer_core import PacketSnifferEngine

app = FastAPI(title="CodeAlpha Network Sniffer Dashboard")

engine = PacketSnifferEngine()
active_websockets: List[WebSocket] = []
packet_history: List[dict] = []
MAX_HISTORY = 300

@app.on_event("startup")
async def startup_event():
    # Register callback from engine into event loop
    loop = asyncio.get_event_loop()

    def on_packet(pkt):
        packet_history.append(pkt)
        if len(packet_history) > MAX_HISTORY:
            packet_history.pop(0)

        # Broadcast to active WebSockets
        if active_websockets:
            msg = json.dumps({"type": "packet", "data": pkt, "stats": engine.stats})
            for ws in list(active_websockets):
                try:
                    asyncio.run_coroutine_threadsafe(ws.send_text(msg), loop)
                except Exception:
                    pass

    engine.register_callback(on_packet)
    engine.start()

@app.on_event("shutdown")
def shutdown_event():
    engine.stop()

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_websockets.append(websocket)
    try:
        # Send initial batch and stats
        await websocket.send_text(json.dumps({
            "type": "init",
            "history": packet_history[-50:],
            "stats": engine.stats,
            "mode": engine.mode
        }))
        while True:
            data = await websocket.receive_text()
            cmd = json.loads(data)
            if cmd.get("action") == "clear":
                packet_history.clear()
            elif cmd.get("action") == "toggle":
                if engine.is_running:
                    engine.stop()
                else:
                    engine.start()
                await websocket.send_text(json.dumps({
                    "type": "status",
                    "running": engine.is_running
                }))
    except WebSocketDisconnect:
        if websocket in active_websockets:
            active_websockets.remove(websocket)
    except Exception:
        if websocket in active_websockets:
            active_websockets.remove(websocket)

@app.get("/api/stats")
async def get_stats():
    return JSONResponse({
        "stats": engine.stats,
        "is_running": engine.is_running,
        "mode": engine.mode,
        "history_count": len(packet_history)
    })

@app.get("/", response_class=HTMLResponse)
async def get_index():
    return HTML_CONTENT

HTML_CONTENT = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CodeAlpha | Network Traffic Analyzer & Sniffer</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Outfit:wght@400;600;700;800&display=swap" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        :root {
            --bg-base: #0a0d14;
            --bg-surface: #111726;
            --bg-card: #161f33;
            --border: #222f4c;
            --accent-cyan: #00f0ff;
            --accent-blue: #3b82f6;
            --accent-green: #10b981;
            --accent-purple: #8b5cf6;
            --accent-yellow: #f59e0b;
            --accent-red: #ef4444;
            --text-primary: #f8fafc;
            --text-muted: #94a3b8;
            --font-sans: 'Outfit', sans-serif;
            --font-mono: 'JetBrains Mono', monospace;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            background-color: var(--bg-base);
            color: var(--text-primary);
            font-family: var(--font-sans);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            overflow-x: hidden;
        }

        /* Header */
        header {
            background: linear-gradient(180deg, rgba(17, 23, 38, 0.95) 0%, rgba(10, 13, 20, 0.8) 100%);
            border-bottom: 1px solid var(--border);
            padding: 16px 28px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            position: sticky;
            top: 0;
            z-index: 100;
            backdrop-filter: blur(12px);
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 14px;
        }

        .badge-logo {
            background: linear-gradient(135deg, #00f0ff 0%, #3b82f6 100%);
            color: #000;
            font-weight: 800;
            font-size: 15px;
            padding: 8px 12px;
            border-radius: 8px;
            letter-spacing: 0.5px;
            box-shadow: 0 0 20px rgba(0, 240, 255, 0.3);
        }

        .title-block h1 {
            font-size: 18px;
            font-weight: 700;
            letter-spacing: -0.3px;
        }

        .title-block p {
            font-size: 12px;
            color: var(--text-muted);
        }

        .status-badge {
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 12px;
            font-family: var(--font-mono);
            background: rgba(16, 185, 129, 0.1);
            color: var(--accent-green);
            border: 1px solid rgba(16, 185, 129, 0.3);
            padding: 6px 14px;
            border-radius: 999px;
        }

        .status-pulse {
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: var(--accent-green);
            box-shadow: 0 0 10px var(--accent-green);
            animation: pulse 1.8s infinite;
        }

        @keyframes pulse {
            0% { transform: scale(0.9); opacity: 0.7; }
            50% { transform: scale(1.3); opacity: 1; }
            100% { transform: scale(0.9); opacity: 0.7; }
        }

        .controls {
            display: flex;
            gap: 10px;
        }

        .btn {
            background: var(--bg-card);
            border: 1px solid var(--border);
            color: var(--text-primary);
            padding: 8px 16px;
            font-size: 13px;
            font-weight: 600;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.2s;
            display: flex;
            align-items: center;
            gap: 6px;
        }

        .btn:hover {
            border-color: var(--accent-cyan);
            box-shadow: 0 0 12px rgba(0, 240, 255, 0.2);
            transform: translateY(-1px);
        }

        .btn-primary {
            background: linear-gradient(135deg, #00f0ff, #3b82f6);
            color: #000;
            border: none;
        }

        /* Layout Grid */
        .container {
            padding: 24px 28px;
            display: grid;
            grid-template-columns: 1fr 340px;
            gap: 24px;
            flex: 1;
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
            padding: 16px 20px;
            position: relative;
            overflow: hidden;
        }

        .kpi-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 2px;
            background: linear-gradient(90deg, var(--accent-cyan), transparent);
        }

        .kpi-label {
            font-size: 12px;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 6px;
        }

        .kpi-value {
            font-size: 26px;
            font-weight: 700;
            font-family: var(--font-mono);
            color: var(--text-primary);
        }

        /* Main Packet Stream Table */
        .stream-panel {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            display: flex;
            flex-direction: column;
            height: calc(100vh - 240px);
            overflow: hidden;
        }

        .stream-header {
            padding: 14px 20px;
            border-bottom: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: space-between;
            background: rgba(22, 31, 51, 0.4);
        }

        .filter-bar {
            display: flex;
            gap: 10px;
            align-items: center;
        }

        .filter-input {
            background: var(--bg-card);
            border: 1px solid var(--border);
            color: var(--text-primary);
            padding: 6px 12px;
            font-size: 12px;
            font-family: var(--font-mono);
            border-radius: 6px;
            outline: none;
            width: 220px;
        }

        .filter-input:focus {
            border-color: var(--accent-cyan);
        }

        .filter-select {
            background: var(--bg-card);
            border: 1px solid var(--border);
            color: var(--text-primary);
            padding: 6px 10px;
            font-size: 12px;
            border-radius: 6px;
            outline: none;
        }

        .table-wrap {
            flex: 1;
            overflow-y: auto;
            position: relative;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            font-family: var(--font-mono);
            font-size: 12px;
        }

        th {
            position: sticky;
            top: 0;
            background: var(--bg-card);
            color: var(--text-muted);
            text-align: left;
            padding: 10px 14px;
            border-bottom: 1px solid var(--border);
            font-weight: 600;
            letter-spacing: 0.5px;
            z-index: 10;
        }

        td {
            padding: 9px 14px;
            border-bottom: 1px solid rgba(34, 47, 76, 0.4);
            white-space: nowrap;
        }

        tbody tr {
            cursor: pointer;
            transition: background 0.15s;
        }

        tbody tr:hover {
            background: rgba(0, 240, 255, 0.06);
        }

        .badge-proto {
            display: inline-block;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }

        .proto-TCP { background: rgba(16, 185, 129, 0.15); color: #10b981; }
        .proto-UDP { background: rgba(59, 130, 246, 0.15); color: #60a5fa; }
        .proto-DNS { background: rgba(0, 240, 255, 0.15); color: #00f0ff; }
        .proto-HTTP { background: rgba(245, 158, 11, 0.15); color: #f59e0b; }
        .proto-HTTPS { background: rgba(139, 92, 246, 0.15); color: #a78bfa; }
        .proto-ICMP { background: rgba(239, 68, 68, 0.15); color: #f87171; }
        .proto-Other { background: rgba(148, 163, 184, 0.15); color: #94a3b8; }

        /* Sidebar Charts */
        .sidebar {
            display: flex;
            flex-direction: column;
            gap: 20px;
        }

        .panel-card {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 18px;
        }

        .panel-title {
            font-size: 14px;
            font-weight: 700;
            margin-bottom: 14px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .chart-box {
            height: 200px;
            position: relative;
        }

        /* Inspector Modal */
        .modal {
            display: none;
            position: fixed;
            inset: 0;
            background: rgba(0,0,0,0.7);
            backdrop-filter: blur(5px);
            z-index: 200;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }

        .modal.open {
            display: flex;
        }

        .modal-content {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            width: 100%;
            max-width: 750px;
            max-height: 85vh;
            display: flex;
            flex-direction: column;
            overflow: hidden;
            box-shadow: 0 20px 40px rgba(0,0,0,0.5);
        }

        .modal-header {
            padding: 16px 20px;
            border-bottom: 1px solid var(--border);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .modal-body {
            padding: 20px;
            overflow-y: auto;
            font-family: var(--font-mono);
            font-size: 12px;
        }

        .hex-view {
            background: var(--bg-base);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 14px;
            color: #38bdf8;
            line-height: 1.6;
            white-space: pre-wrap;
            overflow-x: auto;
        }

        .close-btn {
            background: transparent;
            border: none;
            color: var(--text-muted);
            font-size: 20px;
            cursor: pointer;
        }
        .close-btn:hover { color: #fff; }
    </style>
</head>
<body>
    <header>
        <div class="brand">
            <span class="badge-logo">CODEALPHA</span>
            <div class="title-block">
                <h1>Cyber Security Task 1: Basic Network Sniffer</h1>
                <p>Live Packet Sniffing & Protocol Dissection System</p>
            </div>
        </div>
        <div style="display:flex; align-items:center; gap: 16px;">
            <div class="status-badge">
                <span class="status-pulse" id="statusPulse"></span>
                <span id="engineStatus">ENGINE ACTIVE</span>
            </div>
            <div class="controls">
                <button class="btn btn-primary" id="toggleBtn" onclick="toggleEngine()">Pause Capture</button>
                <button class="btn" onclick="clearStream()">Clear List</button>
            </div>
        </div>
    </header>

    <div class="container">
        <!-- Main Column -->
        <div>
            <!-- KPI Statistics -->
            <div class="kpi-row">
                <div class="kpi-card">
                    <div class="kpi-label">Total Packets</div>
                    <div class="kpi-value" id="kpiTotal">0</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">Total Bytes</div>
                    <div class="kpi-value" id="kpiBytes">0 B</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">Active Protocol</div>
                    <div class="kpi-value" id="kpiTopProto" style="color: var(--accent-cyan); font-size: 22px;">TCP</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">Capture Mode</div>
                    <div class="kpi-value" id="kpiMode" style="font-size: 16px; color: var(--accent-green); padding-top: 4px;">ACTIVE</div>
                </div>
            </div>

            <!-- Packet Stream -->
            <div class="stream-panel">
                <div class="stream-header">
                    <div style="font-weight: 700; font-size: 14px;">Live Packet Inspector</div>
                    <div class="filter-bar">
                        <input type="text" class="filter-input" id="searchFilter" placeholder="Filter by IP, Port or Info..." oninput="filterPackets()">
                        <select class="filter-select" id="protoFilter" onchange="filterPackets()">
                            <option value="">All Protocols</option>
                            <option value="TCP">TCP</option>
                            <option value="UDP">UDP</option>
                            <option value="DNS">DNS</option>
                            <option value="HTTP">HTTP</option>
                            <option value="HTTPS">HTTPS</option>
                            <option value="ICMP">ICMP</option>
                        </select>
                    </div>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>#</th>
                                <th>Time</th>
                                <th>Source IP:Port</th>
                                <th>Destination IP:Port</th>
                                <th>Protocol</th>
                                <th>Length</th>
                                <th>Info</th>
                            </tr>
                        </thead>
                        <tbody id="packetTableBody">
                            <!-- Packets injected dynamically -->
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- Sidebar Column -->
        <div class="sidebar">
            <div class="panel-card">
                <div class="panel-title">
                    <span>Protocol Breakdown</span>
                    <span style="font-size: 11px; color: var(--text-muted);">Real-Time</span>
                </div>
                <div class="chart-box">
                    <canvas id="protoChart"></canvas>
                </div>
            </div>

            <div class="panel-card">
                <div class="panel-title">
                    <span>Internship Details</span>
                </div>
                <div style="font-size: 12px; line-height: 1.6; color: var(--text-muted);">
                    <p style="margin-bottom: 8px;"><strong style="color: #fff;">Task:</strong> Task 1 - Basic Network Sniffer</p>
                    <p style="margin-bottom: 8px;"><strong style="color: #fff;">Libraries:</strong> Scapy, Sockets, FastAPI</p>
                    <p style="margin-bottom: 8px;"><strong style="color: #fff;">Output:</strong> Live Packet Headers & Payload Hex Dumps</p>
                    <p><strong style="color: #fff;">Status:</strong> Ready for LinkedIn demo video submission.</p>
                </div>
            </div>
        </div>
    </div>

    <!-- Packet Inspector Modal -->
    <div class="modal" id="packetModal">
        <div class="modal-content">
            <div class="modal-header">
                <h3 id="modalTitle">Packet Inspection</h3>
                <button class="close-btn" onclick="closeModal()">&times;</button>
            </div>
            <div class="modal-body">
                <div id="modalDetails" style="margin-bottom: 16px; line-height: 1.8;"></div>
                <h4 style="margin-bottom: 8px; color: var(--accent-cyan);">Payload Hex & ASCII Dump</h4>
                <pre class="hex-view" id="modalHex"></pre>
            </div>
        </div>
    </div>

    <script>
        let ws;
        let packets = [];
        let isPaused = false;
        let chart;
        let protoStats = { TCP: 0, UDP: 0, DNS: 0, HTTP: 0, HTTPS: 0, ICMP: 0, Other: 0 };

        function initChart() {
            const ctx = document.getElementById('protoChart').getContext('2d');
            chart = new Chart(ctx, {
                type: 'doughnut',
                data: {
                    labels: ['TCP', 'UDP', 'DNS', 'HTTP', 'HTTPS', 'ICMP'],
                    datasets: [{
                        data: [1, 1, 1, 1, 1, 1],
                        backgroundColor: [
                            '#10b981', '#3b82f6', '#00f0ff', '#f59e0b', '#8b5cf6', '#ef4444'
                        ],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 10 } } }
                    }
                }
            });
        }

        function connectWS() {
            const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
            ws = new WebSocket(`${proto}//${location.host}/ws`);

            ws.onmessage = (event) => {
                const msg = JSON.parse(event.data);
                if (msg.type === 'init') {
                    document.getElementById('kpiMode').innerText = msg.mode;
                    if (msg.history) {
                        msg.history.forEach(addPacketToUI);
                    }
                    if (msg.stats) updateStats(msg.stats);
                } else if (msg.type === 'packet') {
                    if (!isPaused) {
                        addPacketToUI(msg.data);
                    }
                    if (msg.stats) updateStats(msg.stats);
                }
            };

            ws.onclose = () => {
                setTimeout(connectWS, 2000);
            };
        }

        function addPacketToUI(pkt) {
            packets.push(pkt);
            if (packets.length > 250) packets.shift();

            const tbody = document.getElementById('packetTableBody');
            const row = document.createElement('tr');
            row.setAttribute('data-id', pkt.id || packets.length);
            row.onclick = () => openModal(pkt);

            const protoClass = `proto-${pkt.protocol}` in { 'proto-TCP':1,'proto-UDP':1,'proto-DNS':1,'proto-HTTP':1,'proto-HTTPS':1,'proto-ICMP':1 } 
                ? `proto-${pkt.protocol}` : 'proto-Other';

            const src = pkt.src_port ? `${pkt.src_ip}:${pkt.src_port}` : pkt.src_ip;
            const dst = pkt.dst_port ? `${pkt.dst_ip}:${pkt.dst_port}` : pkt.dst_ip;

            row.innerHTML = `
                <td style="color: var(--text-muted);">${packets.length}</td>
                <td style="color: var(--text-muted);">${pkt.timestamp}</td>
                <td>${src}</td>
                <td>${dst}</td>
                <td><span class="badge-proto ${protoClass}">${pkt.protocol}</span></td>
                <td>${pkt.length}</td>
                <td style="max-width: 320px; overflow: hidden; text-overflow: ellipsis;">${escapeHtml(pkt.info)}</td>
            `;

            tbody.appendChild(row);
            row.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }

        function updateStats(stats) {
            document.getElementById('kpiTotal').innerText = stats.total.toLocaleString();
            
            const bytes = stats.total_bytes || 0;
            let byteStr = bytes + ' B';
            if (bytes > 1024 * 1024) byteStr = (bytes / (1024 * 1024)).toFixed(2) + ' MB';
            else if (bytes > 1024) byteStr = (bytes / 1024).toFixed(1) + ' KB';
            document.getElementById('kpiBytes').innerText = byteStr;

            if (chart) {
                chart.data.datasets[0].data = [
                    stats.TCP || 0,
                    stats.UDP || 0,
                    stats.DNS || 0,
                    stats.HTTP || 0,
                    stats.HTTPS || 0,
                    stats.ICMP || 0
                ];
                chart.update();
            }
        }

        function filterPackets() {
            const search = document.getElementById('searchFilter').value.toLowerCase();
            const proto = document.getElementById('protoFilter').value.toUpperCase();
            const rows = document.querySelectorAll('#packetTableBody tr');

            rows.forEach(row => {
                const text = row.innerText.toLowerCase();
                const matchesSearch = !search || text.includes(search);
                const matchesProto = !proto || text.includes(proto.toLowerCase());
                row.style.display = matchesSearch && matchesProto ? '' : 'none';
            });
        }

        function toggleEngine() {
            isPaused = !isPaused;
            const btn = document.getElementById('toggleBtn');
            const pulse = document.getElementById('statusPulse');
            const status = document.getElementById('engineStatus');

            if (isPaused) {
                btn.innerText = 'Resume Capture';
                btn.classList.remove('btn-primary');
                pulse.style.background = '#f59e0b';
                pulse.style.boxShadow = '0 0 10px #f59e0b';
                status.innerText = 'CAPTURE PAUSED';
            } else {
                btn.innerText = 'Pause Capture';
                btn.classList.add('btn-primary');
                pulse.style.background = '#10b981';
                pulse.style.boxShadow = '0 0 10px #10b981';
                status.innerText = 'ENGINE ACTIVE';
            }
        }

        function clearStream() {
            packets = [];
            document.getElementById('packetTableBody').innerHTML = '';
        }

        function openModal(pkt) {
            document.getElementById('modalTitle').innerText = `Packet Inspection: ${pkt.protocol} (${pkt.src_ip} -> ${pkt.dst_ip})`;
            document.getElementById('modalDetails').innerHTML = `
                <div><strong>Timestamp:</strong> ${pkt.timestamp}</div>
                <div><strong>Source:</strong> ${pkt.src_ip} ${pkt.src_port ? '(Port ' + pkt.src_port + ')' : ''}</div>
                <div><strong>Destination:</strong> ${pkt.dst_ip} ${pkt.dst_port ? '(Port ' + pkt.dst_port + ')' : ''}</div>
                <div><strong>Protocol:</strong> ${pkt.protocol}</div>
                <div><strong>Total Length:</strong> ${pkt.length} bytes</div>
                <div><strong>Layer Details:</strong> ${escapeHtml(pkt.info)}</div>
            `;
            document.getElementById('modalHex').innerText = pkt.payload_hex || 'No payload data available in this packet.';
            document.getElementById('packetModal').classList.add('open');
        }

        function closeModal() {
            document.getElementById('packetModal').classList.remove('open');
        }

        function escapeHtml(str) {
            return (str || '').replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        }

        window.onload = () => {
            initChart();
            connectWS();
        };
    </script>
</body>
</html>
"""

if __name__ == "__main__":
    print("[*] Starting CodeAlpha Network Sniffer Web Server on http://127.0.0.1:8000 ...")
    uvicorn.run("sniffer_web:app", host="127.0.0.1", port=8000, reload=False)
