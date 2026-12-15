"""
Phishing URL Detector
Author : Dev Gupta (Roll No: 2026B17910064)
College: ABES Engineering College
Course : HCL Tech Career Shaper - Cyber Analyst

A simple rule-based tool that checks a URL for common phishing signs
and gives it a risk score from 0 to 100.

This tool only ANALYSES the text of a URL. It never opens the website.
"""

import re
import sys
from urllib.parse import urlparse

# Words that attackers often put in fake links
SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "bank",
    "password", "confirm", "signin", "wallet", "free", "bonus",
]

# Domain endings that are often abused for cheap fake sites
RISKY_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click"]

# Known URL shortener services (they hide the real destination)
SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly"]

# Popular brands that phishers like to imitate
BRANDS = ["paypal", "google", "amazon", "facebook", "microsoft", "apple", "sbi", "hdfc", "paytm"]

# The real domains of those brands
REAL_BRAND_DOMAINS = [
    "paypal.com", "google.com", "amazon.com", "amazon.in", "facebook.com",
    "microsoft.com", "apple.com", "onlinesbi.sbi", "hdfcbank.com", "paytm.com",
]


def get_host(url):
    """Return the host name of a URL (adds http:// if missing)."""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    parsed = urlparse(url)
    return url, (parsed.hostname or "").lower()


def is_ip_address(host):
    """True if the host is a raw IPv4 address like 192.168.1.1"""
    return re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) is not None


def analyze_url(raw_url):
    """
    Check a URL against all rules.
    Returns (score, verdict, reasons)
    """
    url, host = get_host(raw_url.strip())
    reasons = []
    score = 0

    # Rule 1: IP address instead of a domain name
    if is_ip_address(host):
        score += 25
        reasons.append("Uses an IP address instead of a domain name (+25)")

    # Rule 2: '@' symbol hides the real destination
    if "@" in url:
        score += 20
        reasons.append("Contains '@' which can hide the real website (+20)")

    # Rule 3: no HTTPS
    if not url.lower().startswith("https://"):
        score += 10
        reasons.append("Does not use HTTPS (+10)")

    # Rule 4: very long URL
    if len(url) > 75:
        score += 10
        reasons.append("URL is very long (" + str(len(url)) + " characters) (+10)")

    # Rule 5: too many subdomains (a.b.c.d.example.com)
    if host.count(".") >= 4:
        score += 15
        reasons.append("Too many subdomains (+15)")

    # Rule 6: many hyphens in the host name
    if host.count("-") >= 2:
        score += 10
        reasons.append("Many hyphens in the domain name (+10)")

    # Rule 7: suspicious words in the URL
    found = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if found:
        points = min(5 * len(found), 20)
        score += points
        reasons.append("Suspicious words found: " + ", ".join(found) + " (+" + str(points) + ")")

    # Rule 8: risky domain ending
    if any(host.endswith(t) for t in RISKY_TLDS):
        score += 15
        reasons.append("Uses a risky domain ending (+15)")

    # Rule 9: URL shortener
    if host in SHORTENERS:
        score += 15
        reasons.append("Uses a URL shortener that hides the destination (+15)")

    # Rule 10: pretends to be a famous brand
    is_real = any(host == d or host.endswith("." + d) for d in REAL_BRAND_DOMAINS)
    if not is_real:
        for brand in BRANDS:
            if brand in host:
                score += 25
                reasons.append("Looks like it imitates '" + brand + "' but is not the real site (+25)")
                break

    # Rule 11: punycode (look-alike unicode characters)
    if "xn--" in host:
        score += 20
        reasons.append("Contains look-alike (punycode) characters (+20)")

    score = min(score, 100)

    if score >= 60:
        verdict = "PHISHING (High Risk)"
    elif score >= 30:
        verdict = "SUSPICIOUS (Medium Risk)"
    else:
        verdict = "LIKELY SAFE (Low Risk)"

    if not reasons:
        reasons.append("No phishing signs found")

    return score, verdict, reasons


def print_report(url):
    score, verdict, reasons = analyze_url(url)
    print("=" * 60)
    print("URL     :", url)
    print("Score   :", str(score) + "/100")
    print("Verdict :", verdict)
    print("Reasons :")
    for r in reasons:
        print("   -", r)
    print("=" * 60)


def main():
    print("PHISHING URL DETECTOR  |  by Dev Gupta")
    if len(sys.argv) > 1:
        for u in sys.argv[1:]:
            print_report(u)
        return
    print("Type a URL to check (or 'q' to quit)")
    while True:
        u = input("\nEnter URL: ").strip()
        if u.lower() in ("q", "quit", "exit"):
            print("Bye!")
            break
        if u:
            print_report(u)


if __name__ == "__main__":
    main()
