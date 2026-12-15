# Phishing URL Detector

A simple Python tool that checks a URL for common phishing signs and gives it a **risk score from 0 to 100**.

- **Author:** Dev Gupta (Roll No: 2026B17910064)
- **College:** ABES Engineering College
- **Course:** HCL Tech Career Shaper - Cyber Analyst

## Why this project?
Phishing is one of the most common cyber attacks. Attackers send fake links that look like real websites to steal passwords and money. This tool helps users spot suspicious links **before** clicking them.

## How it works
The tool reads only the **text** of the URL (it never opens the website) and applies 11 rules:

| # | Rule | Points |
|---|------|--------|
| 1 | IP address instead of domain name | +25 |
| 2 | `@` symbol in URL | +20 |
| 3 | No HTTPS | +10 |
| 4 | Very long URL (over 75 characters) | +10 |
| 5 | Too many subdomains | +15 |
| 6 | Many hyphens in domain | +10 |
| 7 | Suspicious words (login, verify, bank...) | up to +20 |
| 8 | Risky domain ending (.tk, .xyz...) | +15 |
| 9 | URL shortener (bit.ly...) | +15 |
| 10 | Imitates a famous brand | +25 |
| 11 | Look-alike (punycode) characters | +20 |

**Verdict:** 0-29 Likely Safe, 30-59 Suspicious, 60-100 Phishing.

## How to run
Requires Python 3.8+. No extra libraries needed.

```bash
# check one or more URLs directly
python phishing_detector.py "http://secure-paypal-login.verify-account.tk/update"

# or run interactively
python phishing_detector.py
```

## Sample output
See [sample_output.txt](sample_output.txt).

```
URL     : http://secure-paypal-login.verify-account.tk/update
Score   : 80/100
Verdict : PHISHING (High Risk)
```

## Limitations and future scope
- Rule-based, so it can give false positives or miss new tricks.
- Future: machine learning model, live blacklist check (e.g. PhishTank), browser extension.

## Disclaimer
Made for educational purposes only.
