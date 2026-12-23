# Remediation checklist — Finwise

Quick developer-facing reference. Full detail, CVSS and code for every item is in
`../report/finwise-pentest-report.pdf` (Section 6). Tick these off and re-test against
the steps in the report / `../evidence/burp-recreation-guide.md`.

| ID | Root cause | Fix (one line) | Priority |
|----|-----------|----------------|----------|
| FW-01 | SQL built by string concatenation in `/login` | Parameterised query; validate username | 🔴 Now |
| FW-02 | JWT verifier trusts `alg`, accepts `none` | Pin `algorithms=['HS256']`; use PyJWT | 🔴 Now |
| FW-03 | Admin check reads role from client JWT | Look up role server-side per request; deny by default | 🟠 Urgent |
| FW-04 | Weak hard-coded secret `s3cr3t` | 256-bit random key from env/secrets manager | 🟠 Urgent |
| FW-05 | `/profile/avatar` fetches any URL | Scheme + host allow-list; block private IPs; no redirects | 🟠 Urgent |
| FW-06 | Support body rendered unescaped to admin | Auto-escape output; CSP; `HttpOnly` cookie | 🟠 Urgent |
| FW-07 | `debug=True`, raw SQL errors returned | `debug=False`; prod WSGI; generic errors | 🟠 Urgent |
| FW-08 | Default `admin123`; no lockout/MFA | Force reset; policy; rate limit; MFA for admins | 🟠 Urgent |
| FW-09 | `/api/account/<id>` no ownership check | Enforce object-level authorisation | 🟡 Normal |
| FW-10 | `/api/user/<id>` no ownership check | Same central authz helper | 🟡 Normal |
| FW-11 | UNION SQLi in `/search` | Parameterised query; escape LIKE; least-priv DB | 🟡 Normal |
| FW-12 | `q` reflected unescaped | Template auto-escaping; CSP | 🟡 Normal |
| FW-13 | Transfer `note` stored unescaped | Auto-escape on render | 🟡 Normal |
| FW-14 | Unsalted MD5 password hashes | Argon2id (salted, memory-hard) | 🟡 Normal |
| FW-15 | No security headers; non-HttpOnly cookie | Flask-Talisman; secure cookie flags | 🔵 Hygiene |

## The five patterns behind all 15 findings

1. **Trusting input in a query** → always parameterise (FW-01, FW-11).
2. **Trusting input on render** → always output-encode; add CSP (FW-06, FW-12, FW-13).
3. **Trusting the client for identity/role** → verify server-side (FW-02, FW-03, FW-04,
   FW-09, FW-10).
4. **Trusting a user-supplied URL/target** → allow-list and block internal ranges
   (FW-05).
5. **Insecure defaults** → debug off, headers on, strong secrets, strong hashing, MFA
   (FW-07, FW-08, FW-14, FW-15).

## Secure-cookie + headers snippet (fixes FW-06/12/13/15 blast radius)

```python
@app.after_request
def secure_headers(resp):
    resp.headers['Content-Security-Policy'] = "default-src 'self'"
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains'
    return resp

# issue session tokens that script cannot read:
resp.set_cookie('session_token', token, httponly=True, secure=True, samesite='Strict')
```
