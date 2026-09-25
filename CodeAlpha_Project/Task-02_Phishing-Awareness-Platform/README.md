# Task 2 - Phishing Awareness Training Platform

An interactive web app I made for the CodeAlpha internship that teaches people how to spot phishing emails and sketchy links. It has a simulated email inbox where you try to figure out which messages are legit and which are attacks, plus a URL analyzer that scores any link you throw at it.

## What's in it

**Simulated Inbox (training mode):**
- 4 realistic email scenarios — fake Google security alerts, GitHub notifications, HR payroll scams, delivery fee traps
- You read each email and decide: "Phishing" or "Legitimate"
- After you answer, it breaks down exactly what red flags you should've caught (spoofed sender domains, urgency tricks, raw IP links, generic greetings)
- Tracks your score as you go

**URL Threat Analyzer:**
- Paste any suspicious URL and it checks 9 different indicators:
  - Is the hostname a raw IP address?
  - HTTP vs HTTPS?
  - Sketchy TLDs like `.xyz`, `.top`, `.tk`
  - Too many subdomains (domain spoofing trick)
  - Brand keywords on the wrong domain (`login-paypal-verify.com`)
  - Hidden `@` character in URL (browser redirect trick)
  - High Shannon entropy (algorithmically generated domains)
  - Punycode / IDN homoglyph attacks
  - Excessive hyphens (typosquatting indicator)
- Gives a 0–100 risk score with a clear verdict

**Knowledge base tab:**
- Quick reference cards for spear phishing, whaling, smishing, vishing, MFA, and email auth protocols (SPF/DKIM/DMARC)

## Files

```
Task-02_Phishing-Awareness-Platform/
├── app.py                # web server + all the frontend UI
├── phishing_detector.py  # URL analysis engine + email scenarios
├── requirements.txt
└── README.md
```

## Running it

```bash
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:8001` — everything runs in the browser, no separate frontend build needed.

## How the URL analyzer works

It's all heuristic-based, no external API calls. The `analyze_url()` function parses the URL, checks each indicator, adds risk points (0–35 per indicator depending on severity), and caps the total at 100. For example:

- Raw IP hostname → +35 points
- Punycode detected → +35 points
- HTTP (no TLS) → +15 points
- Suspicious TLD → +25 points

If the total hits 70+, it's flagged as high risk. 40–69 is suspicious. Below 40 is probably fine.

The Shannon entropy check is the interesting one — it calculates the "randomness" of the domain string. Legit domains like `google.com` have low entropy. Auto-generated phishing domains like `x7kq9m2v.tk` have high entropy above 3.8.

## What I picked up from this

- How attackers use psychology (urgency, authority, fear) to trick people into clicking
- Real techniques like IDN homoglyph attacks where `а` (Cyrillic) looks identical to `a` (Latin) in a URL
- The difference between spear phishing vs bulk phishing campaigns
- Why email authentication (SPF/DKIM/DMARC) matters so much
- Over 90% of successful cyberattacks start with some form of phishing — user awareness is honestly the best first defense
