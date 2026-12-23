# Project 3 — Vulnerable web app + full penetration-test report

A complete, portfolio-ready security project: a web application I wrote from scratch
with deliberate OWASP Top 10 vulnerabilities, a professional penetration-test report
documenting **15 findings across 6 OWASP categories** with CVSS v3.1 scores and
remediation code, and the supporting evidence to back it all up.

Target roles: **AppSec analyst, junior penetration tester, VAPT consultant.**

> ⚠️ **Ethics & authorisation.** The Finwise app is an intentionally vulnerable *lab
> target* meant to be run locally on `127.0.0.1` on a machine you own. Everything here
> is for defensive learning. Only ever test systems you own or have explicit written
> permission to test.

## What's in the box

```
project3-finwise/
├── README.md                     ← you are here
├── app/                          THE TARGET — a vulnerable Flask app I wrote
│   ├── app.py                    single-file app; every flaw annotated inline
│   ├── requirements.txt
│   ├── README.md                 run instructions + safety + seeded accounts
│   └── static/logo.png
├── report/                       THE DELIVERABLE
│   ├── finwise-pentest-report.pdf   24-page report (exec summary → findings → fixes)
│   ├── finwise-pentest-report.html  source for the PDF
│   ├── findings.py                  all findings as structured data
│   ├── build_report.py / render_pdf.py   regenerate the PDF
├── evidence/
│   ├── http-pairs/               7 raw request/response captures (Burp-equivalent)
│   └── burp-recreation-guide.md  how to reproduce every finding in Burp Suite
├── remediation/
│   └── FIXES.md                  developer remediation checklist (before/after)
├── media/
│   ├── shot_*.png                proof-of-concept screenshots used in the report
│   ├── chart_*.png               severity + OWASP coverage charts
│   └── recording-script.md       shot-by-shot script for the 2–3 min exploit video
└── blog-post.md                  write-up of the headline exploit chain
```

## Measurable results

- **15 findings** — 2 Critical, 6 High, 6 Medium, 1 Low.
- **6 OWASP Top 10 (2021) categories** — A01, A02, A03, A05, A07, A10.
- **A real chained exploit** — stored XSS → admin session theft → account takeover,
  plus independent takeover paths via SQLi and JWT forgery.
- **A specific, code-level fix for every finding.**

## Findings at a glance

| ID | Finding | OWASP | CVSS | Severity |
|----|---------|-------|------|----------|
| FW-01 | SQLi login → auth bypass | A03 | 9.8 | Critical |
| FW-02 | JWT `alg:none` accepted | A07 | 9.1 | Critical |
| FW-03 | Broken access control (admin) | A01 | 8.1 | High |
| FW-04 | Weak JWT signing secret | A07 | 8.1 | High |
| FW-05 | SSRF via avatar URL | A10 | 8.5 | High |
| FW-06 | Stored XSS → admin takeover | A03 | 7.6 | High |
| FW-07 | Debug mode / verbose errors | A05 | 7.5 | High |
| FW-08 | Default creds, no lockout/MFA | A07 | 8.1 | High |
| FW-09 | IDOR — account balance & SSN | A01 | 6.5 | Medium |
| FW-10 | IDOR — user PII | A01 | 6.5 | Medium |
| FW-11 | UNION SQLi data dump | A03 | 6.5 | Medium |
| FW-12 | Reflected XSS | A03 | 6.1 | Medium |
| FW-13 | Stored XSS (transfer note) | A03 | 5.4 | Medium |
| FW-14 | Unsalted MD5 passwords | A02 | 5.9 | Medium |
| FW-15 | Missing security headers | A05 | 4.3 | Low |

## How to use this project

1. **Run the target.** `cd app && pip install -r requirements.txt && python3 app.py`,
   then open `http://127.0.0.1:5000`. See `app/README.md`.
2. **Read the report.** `report/finwise-pentest-report.pdf` is the centrepiece.
3. **Reproduce the findings.** Follow `evidence/burp-recreation-guide.md` with Burp
   Suite, or replay the captures in `evidence/http-pairs/`.
4. **Record the demo.** Follow `media/recording-script.md` for the 2–3 minute video.
5. **Publish the blog post.** `blog-post.md` is ready to post.

## Putting this on your CV / portfolio

> *Designed and built an intentionally vulnerable Flask banking application and
> performed a full grey-box penetration test against it, documenting 15 findings across
> 6 OWASP Top 10 categories with CVSS v3.1 scoring, a chained XSS-to-account-takeover
> exploit, raw HTTP evidence, and developer-ready remediation. Produced a 24-page
> client-style report.*

### Make it yours (recommended)
- Replace `<Your Name>` in `report/findings.py`/`build_report.py` cover and re-run
  `python3 build_report.py && python3 render_pdf.py`.
- Add your own findings (try: CSRF, open redirect, mass assignment, rate-limit bypass).
- Record the video and host the blog post; link both from the report.
