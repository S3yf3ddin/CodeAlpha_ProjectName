"""
CodeAlpha Cyber Security Internship - Task 2: Phishing Awareness Training Platform
Web Server & Interactive Simulation Hub
Run with: python app.py
"""

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from phishing_detector import analyze_url, SIMULATION_SCENARIOS

app = FastAPI(title="CodeAlpha Phishing Awareness Platform")

class URLRequest(BaseModel):
    url: str

class AnswerRequest(BaseModel):
    scenario_id: int
    user_choice_phishing: bool

@app.get("/api/scenarios")
async def get_scenarios():
    # Return scenarios without the answers for fair testing
    sanitized = []
    for s in SIMULATION_SCENARIOS:
        sanitized.append({
            "id": s["id"],
            "sender": s["sender"],
            "subject": s["subject"],
            "date": s["date"],
            "body_html": s["body_html"],
            "category": s["category"]
        })
    return JSONResponse(sanitized)

@app.post("/api/verify-answer")
async def verify_answer(req: AnswerRequest):
    scenario = next((s for s in SIMULATION_SCENARIOS if s["id"] == req.scenario_id), None)
    if not scenario:
        return JSONResponse({"error": "Scenario not found"}, status_code=404)

    is_correct = (req.user_choice_phishing == scenario["is_phishing"])
    return JSONResponse({
        "correct": is_correct,
        "is_phishing": scenario["is_phishing"],
        "category": scenario["category"],
        "red_flags": scenario["red_flags"]
    })

@app.post("/api/analyze-url")
async def analyze_url_endpoint(req: URLRequest):
    result = analyze_url(req.url)
    return JSONResponse(result)

@app.get("/", response_class=HTMLResponse)
async def home():
    return HTML_CONTENT

HTML_CONTENT = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CodeAlpha | Phishing Awareness Training Platform</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Outfit:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-base: #0b0f19;
            --bg-surface: #121829;
            --bg-card: #18223c;
            --border: #233154;
            --accent-cyan: #00f0ff;
            --accent-red: #f43f5e;
            --accent-green: #10b981;
            --accent-yellow: #f59e0b;
            --accent-blue: #3b82f6;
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
            background: linear-gradient(180deg, rgba(18, 24, 41, 0.98) 0%, rgba(11, 15, 25, 0.9) 100%);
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
            background: linear-gradient(135deg, #f43f5e, #ff007a);
            color: #fff;
            font-weight: 800;
            font-size: 14px;
            padding: 8px 12px;
            border-radius: 8px;
            letter-spacing: 0.5px;
            box-shadow: 0 0 18px rgba(244, 63, 94, 0.4);
        }

        .nav-tabs {
            display: flex;
            gap: 8px;
            background: var(--bg-surface);
            padding: 4px;
            border-radius: 10px;
            border: 1px solid var(--border);
        }

        .tab-btn {
            background: transparent;
            border: none;
            color: var(--text-muted);
            padding: 8px 18px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s;
        }

        .tab-btn.active {
            background: var(--bg-card);
            color: var(--text-primary);
            border: 1px solid var(--border);
            box-shadow: 0 2px 8px rgba(0,0,0,0.3);
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
            padding: 32px 24px;
            flex: 1;
            width: 100%;
        }

        .tab-content { display: none; }
        .tab-content.active { display: block; animation: fadeIn 0.3s ease; }

        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(6px); }
            to { opacity: 1; transform: translateY(0); }
        }

        /* Simulator Styles */
        .sim-grid {
            display: grid;
            grid-template-columns: 320px 1fr;
            gap: 24px;
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 16px;
            overflow: hidden;
            min-height: 600px;
        }

        .inbox-list {
            background: rgba(18, 24, 41, 0.6);
            border-right: 1px solid var(--border);
            overflow-y: auto;
        }

        .inbox-header {
            padding: 16px 20px;
            font-size: 14px;
            font-weight: 700;
            border-bottom: 1px solid var(--border);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .email-item {
            padding: 16px 20px;
            border-bottom: 1px solid rgba(35, 49, 84, 0.5);
            cursor: pointer;
            transition: background 0.15s;
        }

        .email-item:hover, .email-item.active {
            background: rgba(0, 240, 255, 0.05);
        }

        .email-item.active {
            border-left: 3px solid var(--accent-cyan);
        }

        .email-sender {
            font-size: 13px;
            font-weight: 600;
            margin-bottom: 4px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .email-subject {
            font-size: 12px;
            color: var(--text-muted);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        /* Email Reading Pane */
        .email-view {
            padding: 28px;
            display: flex;
            flex-direction: column;
            overflow-y: auto;
        }

        .email-meta {
            border-bottom: 1px solid var(--border);
            padding-bottom: 20px;
            margin-bottom: 24px;
        }

        .email-meta h2 {
            font-size: 20px;
            margin-bottom: 10px;
            letter-spacing: -0.3px;
        }

        .email-field {
            font-size: 13px;
            margin-bottom: 6px;
            color: var(--text-muted);
        }

        .email-field strong { color: var(--text-primary); }

        .email-body {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            font-size: 14px;
            line-height: 1.7;
            margin-bottom: 24px;
        }

        /* Decision Controls */
        .decision-bar {
            display: flex;
            gap: 16px;
            padding: 18px;
            background: rgba(24, 34, 60, 0.7);
            border: 1px solid var(--border);
            border-radius: 12px;
            align-items: center;
            justify-content: space-between;
        }

        .btn-decision {
            padding: 12px 24px;
            border-radius: 10px;
            font-size: 14px;
            font-weight: 700;
            border: none;
            cursor: pointer;
            transition: all 0.2s;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .btn-phishing {
            background: linear-gradient(135deg, #f43f5e, #e11d48);
            color: #fff;
            box-shadow: 0 4px 14px rgba(244, 63, 94, 0.3);
        }

        .btn-phishing:hover { transform: translateY(-2px); box-shadow: 0 6px 20px rgba(244, 63, 94, 0.5); }

        .btn-legit {
            background: linear-gradient(135deg, #10b981, #059669);
            color: #fff;
            box-shadow: 0 4px 14px rgba(16, 185, 129, 0.3);
        }

        .btn-legit:hover { transform: translateY(-2px); box-shadow: 0 6px 20px rgba(16, 185, 129, 0.5); }

        /* Feedback Result Box */
        .result-box {
            margin-top: 20px;
            padding: 20px;
            border-radius: 12px;
            display: none;
        }

        .result-box.show { display: block; }
        .result-success { background: rgba(16, 185, 129, 0.15); border: 1px solid #10b981; }
        .result-fail { background: rgba(244, 63, 94, 0.15); border: 1px solid #f43f5e; }

        .red-flag-item {
            display: flex;
            align-items: flex-start;
            gap: 10px;
            margin-top: 10px;
            font-size: 13px;
            line-height: 1.5;
        }

        /* URL Analyzer Tab */
        .analyzer-box {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 32px;
        }

        .url-input-wrap {
            display: flex;
            gap: 12px;
            margin-bottom: 28px;
        }

        .url-input {
            flex: 1;
            background: var(--bg-card);
            border: 1px solid var(--border);
            padding: 14px 18px;
            font-size: 14px;
            font-family: var(--font-mono);
            color: var(--text-primary);
            border-radius: 10px;
            outline: none;
        }

        .url-input:focus { border-color: var(--accent-cyan); box-shadow: 0 0 12px rgba(0,240,255,0.2); }

        .btn-scan {
            background: linear-gradient(135deg, #00f0ff, #3b82f6);
            color: #000;
            border: none;
            padding: 14px 28px;
            font-weight: 700;
            font-size: 14px;
            border-radius: 10px;
            cursor: pointer;
            transition: all 0.2s;
        }

        .btn-scan:hover { transform: translateY(-2px); box-shadow: 0 4px 16px rgba(0,240,255,0.4); }

        .verdict-card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 24px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .score-circle {
            width: 90px;
            height: 90px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 24px;
            font-weight: 800;
            font-family: var(--font-mono);
        }

        .score-red { border: 4px solid var(--accent-red); color: var(--accent-red); }
        .score-yellow { border: 4px solid var(--accent-yellow); color: var(--accent-yellow); }
        .score-green { border: 4px solid var(--accent-green); color: var(--accent-green); }

        .indicator-card {
            background: rgba(24, 34, 60, 0.4);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 14px 18px;
            margin-bottom: 10px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        /* Knowledge Base */
        .kb-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 20px;
        }

        .kb-card {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 24px;
            transition: transform 0.2s, border-color 0.2s;
        }

        .kb-card:hover {
            transform: translateY(-4px);
            border-color: var(--accent-cyan);
        }

        .kb-icon { font-size: 32px; margin-bottom: 14px; }
        .kb-card h3 { font-size: 17px; margin-bottom: 10px; }
        .kb-card p { font-size: 13px; color: var(--text-muted); line-height: 1.6; }
    </style>
</head>
<body>
    <header>
        <div class="brand">
            <span class="badge-logo">CODEALPHA</span>
            <div>
                <h1 style="font-size: 16px; font-weight: 700;">Task 2: Phishing Awareness Training Platform</h1>
                <p style="font-size: 12px; color: var(--text-muted);">Social Engineering Defense & Malicious Link Analyzer</p>
            </div>
        </div>
        <div class="nav-tabs">
            <button class="tab-btn active" onclick="switchTab('simulation')">Interactive Training</button>
            <button class="tab-btn" onclick="switchTab('analyzer')">URL Threat Inspector</button>
            <button class="tab-btn" onclick="switchTab('guide')">Defense Guide</button>
        </div>
    </header>

    <div class="container">
        <!-- Tab 1: Interactive Simulation -->
        <div id="tab-simulation" class="tab-content active">
            <div class="sim-grid">
                <div class="inbox-list">
                    <div class="inbox-header">
                        <span>Simulated Inbox</span>
                        <span id="scoreBadge" style="font-size: 12px; color: var(--accent-cyan); font-weight: 700;">Score: 0 / 4</span>
                    </div>
                    <div id="scenarioList">
                        <!-- Populated by JS -->
                    </div>
                </div>

                <div class="email-view">
                    <div class="email-meta">
                        <h2 id="viewSubject">Select an email to inspect</h2>
                        <div class="email-field"><strong>From:</strong> <span id="viewSender">-</span></div>
                        <div class="email-field"><strong>Date:</strong> <span id="viewDate">-</span></div>
                        <div class="email-field"><strong>Security Category:</strong> <span id="viewCategory" style="color: var(--accent-yellow);">-</span></div>
                    </div>

                    <div class="email-body" id="viewBody">
                        Please select an incoming message from the inbox on the left to begin your training session.
                    </div>

                    <div class="decision-bar" id="decisionBar" style="display: none;">
                        <div>
                            <div style="font-weight: 700; font-size: 14px;">Make Your Security Judgment</div>
                            <div style="font-size: 12px; color: var(--text-muted);">Inspect the sender address, urgency, links, and tone.</div>
                        </div>
                        <div style="display: flex; gap: 12px;">
                            <button class="btn-decision btn-legit" onclick="submitJudgment(false)">
                                Mark as Legitimate
                            </button>
                            <button class="btn-decision btn-phishing" onclick="submitJudgment(true)">
                                Report as Phishing
                            </button>
                        </div>
                    </div>

                    <div id="feedbackBox" class="result-box">
                        <h3 id="feedbackTitle" style="font-size: 16px; margin-bottom: 8px;"></h3>
                        <p id="feedbackSummary" style="font-size: 13px; line-height: 1.6; margin-bottom: 12px;"></p>
                        <div id="feedbackFlags"></div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Tab 2: URL Threat Analyzer -->
        <div id="tab-analyzer" class="tab-content">
            <div class="analyzer-box">
                <h2 style="font-size: 20px; margin-bottom: 8px;">Heuristic Phishing URL Analyzer</h2>
                <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 24px;">
                    Inspect suspected hyperlinks for deceptive hostnames, raw IP spoofing, punycode tricks, and high-risk TLDs.
                </p>

                <div class="url-input-wrap">
                    <input type="text" class="url-input" id="scanUrlInput" placeholder="e.g. http://192.168.1.105/auth/google-login?token=92841" value="http://login-payroll-secure.top/portal/auth">
                    <button class="btn-scan" onclick="scanUrl()">Inspect URL</button>
                </div>

                <div id="scanResult" style="display: none;">
                    <div class="verdict-card">
                        <div>
                            <div style="font-size: 12px; text-transform: uppercase; color: var(--text-muted); letter-spacing: 0.5px;">Security Assessment</div>
                            <div id="verdictText" style="font-size: 22px; font-weight: 800; margin: 6px 0;">-</div>
                            <div id="hostnameText" style="font-size: 13px; font-family: var(--font-mono); color: var(--text-muted);">-</div>
                        </div>
                        <div id="scoreCircle" class="score-circle score-red">0</div>
                    </div>

                    <h3 style="font-size: 15px; margin-bottom: 12px;">Detailed Threat Indicators</h3>
                    <div id="indicatorsList"></div>
                </div>
            </div>
        </div>

        <!-- Tab 3: Defense Guide -->
        <div id="tab-guide" class="tab-content">
            <div class="kb-grid">
                <div class="kb-card">
                    <div class="kb-icon">🎯</div>
                    <h3>Spear Phishing</h3>
                    <p>Highly targeted attacks customized with personal information gathered from social media or company directories to manipulate specific employees.</p>
                </div>
                <div class="kb-card">
                    <div class="kb-icon">👑</div>
                    <h3>Whaling (Executive Fraud)</h3>
                    <p>Attacks targeting C-level executives (CEO, CFO) to authorize large financial wire transfers or leak highly confidential corporate data.</p>
                </div>
                <div class="kb-card">
                    <div class="kb-icon">💬</div>
                    <h3>Smishing & Vishing</h3>
                    <p>Attacks conducted via SMS text messages (Smishing) or voice calls (Vishing), often pretending to be banks, tax authorities, or couriers.</p>
                </div>
                <div class="kb-card">
                    <div class="kb-icon">🔗</div>
                    <h3>Typosquatting & IDN Spoofing</h3>
                    <p>Registering domain names that closely resemble legitimate brands using common misspellings or Cyrillic characters (e.g., paypa1.com).</p>
                </div>
                <div class="kb-card">
                    <div class="kb-icon">🔐</div>
                    <h3>Multi-Factor Authentication (MFA)</h3>
                    <p>Enforce hardware security keys or authenticator apps. MFA blocks 99.9% of automated credential theft attempts even if passwords leak.</p>
                </div>
                <div class="kb-card">
                    <div class="kb-icon">🛡️</div>
                    <h3>SPF, DKIM & DMARC</h3>
                    <p>Critical email validation protocols that verify the sending server is authorized by the domain owner, preventing header and sender spoofing.</p>
                </div>
            </div>
        </div>
    </div>

    <script>
        let scenarios = [];
        let currentScenario = null;
        let score = 0;
        let answered = new Set();

        function switchTab(tabId) {
            document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));

            event.target.classList.add('active');
            document.getElementById(`tab-${tabId}`).classList.add('active');
        }

        async function loadScenarios() {
            const res = await fetch('/api/scenarios');
            scenarios = await res.json();
            renderScenarioList();
            if (scenarios.length > 0) {
                selectScenario(scenarios[0].id);
            }
        }

        function renderScenarioList() {
            const list = document.getElementById('scenarioList');
            list.innerHTML = '';
            scenarios.forEach((s, idx) => {
                const item = document.createElement('div');
                item.className = `email-item ${currentScenario && currentScenario.id === s.id ? 'active' : ''}`;
                item.onclick = () => selectScenario(s.id);
                item.innerHTML = `
                    <div class="email-sender">${escapeHtml(s.sender)}</div>
                    <div class="email-subject">${escapeHtml(s.subject)}</div>
                `;
                list.appendChild(item);
            });
        }

        function selectScenario(id) {
            currentScenario = scenarios.find(s => s.id === id);
            renderScenarioList();

            document.getElementById('viewSubject').innerText = currentScenario.subject;
            document.getElementById('viewSender').innerText = currentScenario.sender;
            document.getElementById('viewDate').innerText = currentScenario.date;
            document.getElementById('viewCategory').innerText = currentScenario.category;
            document.getElementById('viewBody').innerHTML = currentScenario.body_html;

            document.getElementById('decisionBar').style.display = 'flex';
            document.getElementById('feedbackBox').className = 'result-box';
        }

        async function submitJudgment(isPhishing) {
            if (!currentScenario) return;

            const res = await fetch('/api/verify-answer', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ scenario_id: currentScenario.id, user_choice_phishing: isPhishing })
            });
            const data = await res.json();

            const box = document.getElementById('feedbackBox');
            const title = document.getElementById('feedbackTitle');
            const summary = document.getElementById('feedbackSummary');
            const flags = document.getElementById('feedbackFlags');

            box.className = `result-box show ${data.correct ? 'result-success' : 'result-fail'}`;

            if (data.correct) {
                title.innerText = 'Correct Decision! Excellent Observation.';
                if (!answered.has(currentScenario.id)) {
                    score++;
                    answered.add(currentScenario.id);
                    document.getElementById('scoreBadge').innerText = `Score: ${score} / ${scenarios.length}`;
                }
            } else {
                title.innerText = 'Incorrect Judgment! Security Risk Identified.';
            }

            summary.innerText = data.is_phishing 
                ? 'This message is a PHISHING ATTACK. The following red flags expose the attacker:'
                : 'This message is a LEGITIMATE communication. Here is why it is authentic:';

            flags.innerHTML = data.red_flags.map(rf => `
                <div class="red-flag-item">
                    <span>${data.is_phishing ? '⚠️' : '✅'}</span>
                    <span>${escapeHtml(rf)}</span>
                </div>
            `).join('');
        }

        async function scanUrl() {
            const url = document.getElementById('scanUrlInput').value.trim();
            if (!url) return;

            const res = await fetch('/api/analyze-url', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: url })
            });
            const data = await res.json();

            document.getElementById('scanResult').style.display = 'block';
            document.getElementById('verdictText').innerText = data.verdict;
            document.getElementById('hostnameText').innerText = `Target Host: ${data.hostname}`;

            const circle = document.getElementById('scoreCircle');
            circle.innerText = data.risk_score;
            circle.className = `score-circle score-${data.color}`;

            const list = document.getElementById('indicatorsList');
            if (data.flags.length === 0) {
                list.innerHTML = '<div class="indicator-card" style="color: var(--accent-green);">No major threat indicators detected.</div>';
            } else {
                list.innerHTML = data.flags.map(f => `
                    <div class="indicator-card">
                        <div>
                            <strong style="color: #fff;">${escapeHtml(f.name)}</strong>
                            <div style="font-size: 12px; color: var(--text-muted); margin-top: 4px;">${escapeHtml(f.desc)}</div>
                        </div>
                        <span style="font-size: 11px; font-weight: 700; color: ${f.type === 'CRITICAL' ? 'var(--accent-red)' : 'var(--accent-yellow)'}">${f.type}</span>
                    </div>
                `).join('');
            }
        }

        function escapeHtml(str) {
            return (str || '').replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        }

        window.onload = () => {
            loadScenarios();
        };
    </script>
</body>
</html>
"""

if __name__ == "__main__":
    print("[*] Launching CodeAlpha Phishing Awareness Platform on http://127.0.0.1:8001 ...")
    uvicorn.run("app:app", host="127.0.0.1", port=8001, reload=False)
