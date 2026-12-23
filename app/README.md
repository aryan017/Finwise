# Finwise — intentionally vulnerable web app (lab target)

> ⚠️ **FOR SECURITY TRAINING ONLY.** Finwise contains deliberate, unpatched
> vulnerabilities. **Never** deploy it on a public/internet-facing host, never run it
> on a machine with real data, and never reuse this code in a real application. Run it
> **only on `127.0.0.1`** inside an isolated VM or container you control.

Finwise is a mock consumer-banking web app built from scratch to practise web
application penetration testing and to produce a portfolio pentest report. It
intentionally implements a spread of OWASP Top 10 (2021) flaws.

## Run it

Requires Python 3.9+.

```bash
cd app
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python3 app.py
```

Then open **http://127.0.0.1:5000**. The SQLite database (`finwise.db`) is created and
seeded automatically on first run. Delete it to reset state.

## Accounts (seeded)

| Username | Password     | Role  |
|----------|--------------|-------|
| `admin`  | `admin123`   | admin |
| `alice`  | `Password1!` | user  |
| `bob`    | `hunter2`    | user  |
| `carol`  | `letmein`    | user  |

You can also self-register at `/register`. (Part of the point: finding the admin
password is *not* necessary to compromise the app — see the report.)

## Intentional vulnerabilities (map to the report)

| Area | Where | OWASP |
|------|-------|-------|
| SQLi auth bypass | `POST /login` (`username`) | A03 |
| UNION SQLi / data dump | `GET /search` (`q`) | A03 |
| Reflected XSS | `GET /search` (`q`) | A03 |
| Stored XSS → admin | `POST /support` → `/admin/support` | A03 |
| Stored XSS → user | `POST /transfer` (`note`) → `/activity` | A03 |
| IDOR (account/PII) | `GET /api/account/<id>`, `/api/user/<id>` | A01 |
| Broken access control | `GET /admin`, `/admin/support` | A01 |
| Weak JWT secret | token signing (`s3cr3t`) | A07 |
| JWT `alg:none` accepted | token verification | A07 |
| Default/weak creds, no lockout | `/login` | A07 |
| SSRF | `POST /profile/avatar` (`url`) | A10 |
| Debug mode / verbose errors | `app.run(debug=True)` | A05 |
| Missing security headers | all responses | A05 |
| Unsalted MD5 passwords | storage | A02 |

Every flaw is annotated inline in `app.py` with a `VULN (Axx)` comment and a note on
the correct fix. The full write-up, CVSS scores and remediation code are in
`../report/finwise-pentest-report.pdf`.

## A quick taste

```bash
# SQL injection login bypass — no password needed:
#   username:  admin'--      password:  anything
# IDOR — as 'bob', read the admin record:
curl -s http://127.0.0.1:5000/api/account/1 -b "session_token=<your token>"
```
