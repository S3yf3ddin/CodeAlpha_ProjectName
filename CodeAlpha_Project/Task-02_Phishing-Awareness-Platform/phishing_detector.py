"""
CodeAlpha Cyber Security Internship - Task 2: Phishing Awareness Training
Core Heuristic Phishing & URL Threat Analysis Engine
"""

import re
import math
from urllib.parse import urlparse
from typing import Dict, Any, List

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".work",
    ".click", ".loan", ".zip", ".country", ".support", ".accountant"
}

SECURITY_KEYWORDS = {
    "login", "verify", "secure", "update", "account", "banking",
    "password", "auth", "signin", "support", "confirm", "wallet",
    "security", "invoice", "paypal", "apple", "google", "microsoft"
}

def calculate_entropy(string: str) -> float:
    """Calculate Shannon entropy of a string to detect randomized/generated domains."""
    if not string:
        return 0.0
    prob = [float(string.count(c)) / len(string) for c in dict.fromkeys(list(string))]
    entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
    return round(entropy, 2)

def analyze_url(url: str) -> Dict[str, Any]:
    """
    Perform multi-vector heuristic analysis on a given URL.
    Returns risk score (0-100), risk level, and detailed flags.
    """
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    query = parsed.query.lower()

    flags: List[Dict[str, str]] = []
    risk_points = 0

    # 1. Check if Host is an IP Address
    ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    if re.match(ip_pattern, hostname):
        risk_points += 35
        flags.append({
            "type": "CRITICAL",
            "name": "Raw IP Hostname",
            "desc": "URL directly utilizes an IP address instead of a legitimate registered domain name."
        })

    # 2. Check Protocol (HTTP vs HTTPS)
    if parsed.scheme == "http":
        risk_points += 15
        flags.append({
            "type": "WARNING",
            "name": "Unencrypted HTTP Protocol",
            "desc": "Website uses insecure HTTP without TLS encryption for sensitive data."
        })

    # 3. Suspicious or Free TLDs
    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            risk_points += 25
            flags.append({
                "type": "HIGH",
                "name": f"High-Risk TLD ({tld})",
                "desc": "Domain uses a top-level domain frequently associated with spam and disposable phishing hosts."
            })
            break

    # 4. Excessive Subdomains (Domain Spoofing)
    subdomain_parts = hostname.split(".")
    if len(subdomain_parts) > 3:
        risk_points += 20
        flags.append({
            "type": "WARNING",
            "name": "Excessive Subdomains",
            "desc": f"Host contains {len(subdomain_parts)-2} subdomains, often used to disguise malicious target hosts."
        })

    # 5. Phishing / Security Keywords in Subdomain or Path
    detected_keywords = [kw for kw in SECURITY_KEYWORDS if kw in hostname or kw in path]
    if detected_keywords:
        # Check if the target is NOT the official brand
        is_official = any(hostname.endswith(f"{brand}.com") for brand in ["paypal", "google", "apple", "microsoft"])
        if not is_official:
            risk_points += 25
            flags.append({
                "type": "HIGH",
                "name": "Deceptive Brand/Security Keywords",
                "desc": f"URL incorporates security-sensitive words ({', '.join(detected_keywords[:4])}) on an unaffiliated domain."
            })

    # 6. Embedded '@' symbol (Credential trick)
    if "@" in url:
        risk_points += 30
        flags.append({
            "type": "CRITICAL",
            "name": "Embedded User-Auth '@' Character",
            "desc": "URL exploits browser user-info field to hide the real destination domain."
        })

    # 7. Domain Entropy (Random string generation)
    domain_entropy = calculate_entropy(hostname.replace(".", ""))
    if domain_entropy > 3.8 and len(hostname) > 15:
        risk_points += 15
        flags.append({
            "type": "MEDIUM",
            "name": "High Domain Randomness (Entropy)",
            "desc": f"Domain exhibits high entropy ({domain_entropy}), indicating potential algorithmic generation (DGA)."
        })

    # 8. Punycode / Internationalized Domain Names (IDN Homoglyph)
    if "xn--" in hostname:
        risk_points += 35
        flags.append({
            "type": "CRITICAL",
            "name": "Punycode Homoglyph Detected",
            "desc": "Domain uses IDN homoglyphs (e.g. Cyrillic letters) to visually imitate legitimate brand names."
        })

    # 9. Hyphen abuse
    hyphen_count = hostname.count("-")
    if hyphen_count >= 2:
        risk_points += 15
        flags.append({
            "type": "MEDIUM",
            "name": "Multiple Hyphens in Hostname",
            "desc": "Multiple hyphens are commonly used in typo-squatted phishing domains."
        })

    # Bound risk score between 0 and 100
    final_score = min(max(risk_points, 0), 100)

    if final_score >= 70:
        verdict = "MALICIOUS / PHISHING HIGH RISK"
        color = "red"
    elif final_score >= 40:
        verdict = "SUSPICIOUS / PROCEED WITH CAUTION"
        color = "yellow"
    else:
        verdict = "LIKELY LEGITIMATE / LOW RISK"
        color = "green"

    return {
        "url": url,
        "hostname": hostname,
        "risk_score": final_score,
        "verdict": verdict,
        "color": color,
        "flags": flags,
        "indicators_count": len(flags)
    }

# Interactive Simulation Scenarios
SIMULATION_SCENARIOS = [
    {
        "id": 1,
        "sender": "Security Team <security-alert@accounts-googIe-verify.com>",
        "subject": "CRITICAL: Suspicious sign-in attempt blocked on your account",
        "date": "10 minutes ago",
        "body_html": """
            <p>Dear Valued User,</p>
            <p>Someone just attempted to log in to your account from a new location (IP: 185.220.101.5 - Moscow, Russia).</p>
            <p>If this was not you, you MUST immediately verify your credentials within 24 hours, or your account will be permanently deactivated.</p>
            <p style="margin: 20px 0;"><a href="http://192.168.1.105/auth/google-login?token=92841" style="background:#ea4335;color:#fff;padding:10px 18px;text-decoration:none;border-radius:4px;font-weight:bold;">VERIFY MY ACCOUNT NOW</a></p>
            <p>Thank you,<br>Accounts Protection Team</p>
        """,
        "is_phishing": True,
        "red_flags": [
            "Sender domain 'accounts-googIe-verify.com' uses an uppercase 'I' instead of 'l' (typosquatting).",
            "Artificial urgency: 'within 24 hours or your account will be permanently deactivated'.",
            "The verification link points directly to a raw IP address (http://192.168.1.105) instead of google.com.",
            "Generic salutation: 'Dear Valued User' instead of your actual name."
        ],
        "category": "Credential Harvesting"
    },
    {
        "id": 2,
        "sender": "GitHub Notifications <notifications@github.com>",
        "subject": "[GitHub] A personal access token has expired",
        "date": "Yesterday",
        "body_html": """
            <p>Hi seyfeddin,</p>
            <p>Your personal access token <strong>CodeAlpha-Dev-Key</strong> expired on September 25, 2026.</p>
            <p>If you still need access to the GitHub API with this token, you can generate a replacement in your developer settings.</p>
            <p style="margin: 20px 0;"><a href="https://github.com/settings/tokens" style="background:#2ea44f;color:#fff;padding:10px 18px;text-decoration:none;border-radius:4px;font-weight:bold;">Review Tokens</a></p>
            <p>To see all active tokens, visit your settings.<br>Thanks, The GitHub Team</p>
        """,
        "is_phishing": False,
        "red_flags": [
            "Sender domain is authentic (@github.com).",
            "Email addresses the user by their actual username ('Hi seyfeddin').",
            "Hyperlink points directly to the official, secure HTTPS domain (https://github.com/settings/tokens).",
            "No panic-inducing threats or demand for immediate password entry."
        ],
        "category": "Legitimate Notification"
    },
    {
        "id": 3,
        "sender": "Payroll Support <hr-payroll@company-benefit-update.top>",
        "subject": "ACTION REQUIRED: Updated 2026 Direct Deposit & Salary Bonus",
        "date": "Today at 09:14 AM",
        "body_html": """
            <p>Attention All Employees,</p>
            <p>Due to the new fiscal quarter tax adjustments, all staff members must review and confirm their updated direct deposit banking details.</p>
            <p>Failure to update your banking information by 5:00 PM today will delay your upcoming monthly salary disbursement.</p>
            <p style="margin: 20px 0;"><a href="http://login-payroll-secure.top/portal/auth" style="background:#0284c7;color:#fff;padding:10px 18px;text-decoration:none;border-radius:4px;font-weight:bold;">CONFIRM BANKING DETAILS</a></p>
            <p>Human Resources & Compensation Department</p>
        """,
        "is_phishing": True,
        "red_flags": [
            "Sender uses a suspicious .top top-level domain instead of the organization's official corporate domain.",
            "High-pressure time limit: 'by 5:00 PM today will delay your upcoming salary'.",
            "Requests sensitive financial/banking details over an unverified third-party portal.",
            "Generic greeting ('Attention All Employees')."
        ],
        "category": "Business Email Compromise (BEC)"
    },
    {
        "id": 4,
        "sender": "Express Parcel Delivery <service@fedx-tracking-parcel.support>",
        "subject": "Delivery Exception: Package #FX-992019 awaiting clearance fee",
        "date": "2 hours ago",
        "body_html": """
            <p>Hello,</p>
            <p>Your package cannot be delivered due to an outstanding customs clearance fee of $2.49.</p>
            <p>Please pay the clearance fee using the secure link below to avoid package return to sender within 48 hours.</p>
            <p style="margin: 20px 0;"><a href="http://fedx-customs-pay.support/invoice/992019" style="background:#ff6200;color:#fff;padding:10px 18px;text-decoration:none;border-radius:4px;font-weight:bold;">Pay $2.49 Clearance</a></p>
            <p>Express Courier Tracking System</p>
        """,
        "is_phishing": True,
        "red_flags": [
            "Impersonation with misspelling ('fedx' instead of 'fedex').",
            "Sender domain ends with disposable '.support' TLD.",
            "Small fee bait ($2.49) designed to harvest credit card numbers and CVV codes.",
            "No package tracking number that matches genuine FedEx formats."
        ],
        "category": "Smishing / Delivery Scam"
    }
]
