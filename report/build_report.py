# -*- coding: utf-8 -*-
"""Assemble the Finwise pentest report HTML from findings.py, then it is
rendered to PDF by wkhtmltopdf (see build.sh)."""
import os, html, datetime
from findings import FINDINGS

HERE = os.path.dirname(os.path.abspath(__file__))
MEDIA = os.path.abspath(os.path.join(HERE, "..", "media"))

SEV_COLOR = {"Critical": "#7f1d1d", "High": "#dc2626",
             "Medium": "#f59e0b", "Low": "#3b82f6"}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

REPORT_DATE = "29 November 2026"
ENGAGEMENT = "11 - 22 November 2026"

def badge(sev):
    return (f'<span class="badge" style="background:{SEV_COLOR[sev]}">{sev}</span>')

def img(path, caption):
    full = os.path.join(MEDIA, path)
    if not os.path.exists(full):
        return ""
    return (f'<figure><img src="file://{full}" />'
            f'<figcaption>{caption}</figcaption></figure>')

counts = {s: 0 for s in SEV_COLOR}
for f in FINDINGS:
    counts[f["severity"]] += 1
total = len(FINDINGS)

findings_sorted = sorted(FINDINGS, key=lambda f: (SEV_ORDER[f["severity"]], -f["score"]))

# ---------- summary table rows ----------
sum_rows = ""
for f in findings_sorted:
    sum_rows += (
        f'<tr><td><b>{f["id"]}</b></td><td>{f["title"]}</td>'
        f'<td>{f["owasp"].split(":")[0]}</td>'
        f'<td style="text-align:center">{badge(f["severity"])}</td>'
        f'<td style="text-align:center">{f["score"]:.1f}</td></tr>'
    )

# ---------- detailed finding blocks ----------
detail = ""
for i, f in enumerate(findings_sorted, 1):
    steps = "".join(f"<li>{s}</li>" for s in f["steps"])
    evidence = img(f.get("evidence_img") or "", f.get("evidence_caption", "")) \
        if f.get("evidence_img") else ""
    fix_code = html.escape(f["fix_code"])
    detail += f"""
    <section class="finding">
      <div class="fhead" style="border-left:6px solid {SEV_COLOR[f['severity']]}">
        <h3>{f['id']} &nbsp;{html.escape(f['title'])}</h3>
        <div class="meta">
          {badge(f['severity'])}
          <span class="pill">CVSS 3.1 {f['score']:.1f}</span>
          <span class="pill">{f['owasp']}</span>
          <span class="pill">{f['cwe']}</span>
        </div>
        <div class="vector"><b>Vector:</b> <code>{f['vector']}</code></div>
        <div class="vector"><b>Affected:</b> <code>{html.escape(f['component'])}</code></div>
      </div>
      <h4>Description</h4><p>{f['description']}</p>
      <h4>Steps to reproduce</h4><ol>{steps}</ol>
      <h4>Proof of concept</h4><p>{f['poc']}</p>
      {('<h4>Evidence</h4>'+evidence) if evidence else ''}
      <h4>Business impact</h4><p>{f['impact']}</p>
      <h4>Remediation</h4><p>{f['remediation']}</p>
      <pre class="code">{fix_code}</pre>
    </section>
    """

# ---------- CVSS appendix ----------
cvss_rows = ""
for f in findings_sorted:
    cvss_rows += (f'<tr><td><b>{f["id"]}</b></td>'
                  f'<td><code>{f["vector"]}</code></td>'
                  f'<td style="text-align:center">{f["score"]:.1f}</td>'
                  f'<td style="text-align:center">{badge(f["severity"])}</td></tr>')

EVIDENCE = [
    ("pair-01", "SQLi login bypass - request/response showing admin Set-Cookie", "FW-01"),
    ("pair-02", "IDOR - /api/account/1 returning the admin record to user 'bob'", "FW-09"),
    ("pair-03", "JWT alg:none forged token accepted at /admin", "FW-02, FW-03"),
    ("pair-04", "UNION SQLi dumping usernames and password hashes", "FW-11"),
    ("pair-05", "SSRF - server fetching the internal secrets endpoint", "FW-05"),
    ("pair-06", "Reflected XSS payload reflected in /search", "FW-12"),
    ("pair-07", "Verbose SQL error disclosing query and schema", "FW-07"),
]
ev_rows = "".join(
    f'<tr><td><code>{e[0]}.txt</code></td><td>{e[1]}</td><td>{e[2]}</td></tr>'
    for e in EVIDENCE)

TOOLS = [
    ("Burp Suite (Community/Pro)", "Intercepting proxy, Repeater, Intruder - manual request manipulation and fuzzing"),
    ("Browser DevTools", "Inspecting responses, cookies and client-side behaviour"),
    ("sqlmap", "Confirming and characterising SQL injection points"),
    ("jwt_tool / hashcat", "JWT analysis, alg:none forgery and offline secret/hash cracking"),
    ("curl / custom scripts", "Scripted request/response capture and PoC automation"),
    ("Nikto / testssl.sh", "Baseline misconfiguration and header checks"),
]
tool_rows = "".join(f'<tr><td><b>{t[0]}</b></td><td>{t[1]}</td></tr>' for t in TOOLS)

overall = "Critical"  # highest severity present

HTML = f"""<!doctype html><html><head><meta charset="utf-8">
<style>
 @page {{ margin: 20mm 16mm 18mm 16mm; }}
 * {{ box-sizing: border-box; }}
 body {{ font-family: "Helvetica Neue", Arial, sans-serif; color:#1f2733;
        font-size:11.2px; line-height:1.5; margin:0; }}
 h1,h2,h3,h4 {{ color:#0b2e4e; margin:0 0 .4em; }}
 h2 {{ font-size:19px; border-bottom:2px solid #0b2e4e; padding-bottom:4px;
       margin-top:6px; }}
 h3 {{ font-size:14px; }} h4 {{ font-size:11.6px; margin-top:12px;
       text-transform:uppercase; letter-spacing:.04em; color:#355; }}
 p {{ margin:.35em 0; }}
 code {{ font-family:"SF Mono",Consolas,monospace; background:#eef2f7;
         padding:1px 4px; border-radius:3px; font-size:10px; }}
 pre.code {{ background:#0b1727; color:#e6edf3; padding:12px 14px;
        border-radius:7px; font-family:"SF Mono",Consolas,monospace;
        font-size:9.6px; line-height:1.45; white-space:pre-wrap;
        page-break-inside:avoid; }}
 table {{ border-collapse:collapse; width:100%; margin:.6em 0; font-size:10.4px; }}
 th,td {{ border:1px solid #d6deea; padding:6px 8px; text-align:left;
          vertical-align:top; }}
 th {{ background:#0b2e4e; color:#fff; font-weight:600; }}
 tr:nth-child(even) td {{ background:#f6f9fc; }}
 .badge {{ color:#fff; padding:2px 8px; border-radius:10px; font-size:9.2px;
          font-weight:700; white-space:nowrap; }}
 .pill {{ background:#eef2f7; border:1px solid #d6deea; border-radius:10px;
         padding:1px 7px; font-size:9.2px; margin-right:4px; white-space:nowrap; }}
 .cover {{ page-break-after:always; padding-top:60mm; }}
 .cover h1 {{ font-size:34px; margin-bottom:4px; }}
 .cover .sub {{ font-size:16px; color:#355; }}
 .cover .box {{ margin-top:40mm; border-top:3px solid #0b2e4e; padding-top:10px;
               font-size:11px; }}
 .classbar {{ background:#7f1d1d; color:#fff; text-align:center; font-weight:700;
             letter-spacing:.1em; padding:5px; font-size:10px; }}
 section {{ page-break-inside:auto; }}
 .finding {{ page-break-inside:auto; margin-bottom:16px; }}
 .finding .fhead {{ background:#f6f9fc; padding:8px 12px; border-radius:6px;
                   margin-bottom:6px; page-break-inside:avoid; }}
 .finding .meta {{ margin:5px 0; }}
 .vector {{ font-size:10px; margin-top:2px; }}
 figure {{ margin:8px 0; page-break-inside:avoid; text-align:center; }}
 figure img {{ max-width:100%; border:1px solid #c9d4e2; border-radius:5px; }}
 figcaption {{ font-size:9.4px; color:#667; margin-top:3px; font-style:italic; }}
 .kpi {{ display:inline-block; width:23%; text-align:center; border:1px solid #d6deea;
         border-radius:8px; padding:8px 4px; margin:0 .6% 4px; }}
 .kpi .n {{ font-size:26px; font-weight:800; display:block; }}
 .note {{ background:#fff8e6; border:1px solid #f0d58a; border-radius:6px;
         padding:8px 12px; font-size:10px; }}
 .toc li {{ margin:3px 0; }}
 ul,ol {{ margin:.3em 0 .3em 1.1em; padding:0; }}
 .pgbreak {{ page-break-before:always; }}
</style></head><body>

<div class="classbar">CONFIDENTIAL - FOR AUTHORISED RECIPIENTS ONLY</div>

<!-- ================= COVER ================= -->
<div class="cover">
  <div class="sub">Penetration Test Report</div>
  <h1>Finwise Web Application</h1>
  <div class="sub">Security Assessment &amp; Vulnerability Analysis</div>
  <div class="box">
    <table style="border:none">
      <tr><td style="border:none;width:34%"><b>Client / System</b></td>
          <td style="border:none">Finwise (internal training target), v1.3.0</td></tr>
      <tr><td style="border:none"><b>Assessment type</b></td>
          <td style="border:none">Grey-box web application penetration test</td></tr>
      <tr><td style="border:none"><b>Engagement window</b></td>
          <td style="border:none">{ENGAGEMENT}</td></tr>
      <tr><td style="border:none"><b>Report date</b></td>
          <td style="border:none">{REPORT_DATE}</td></tr>
      <tr><td style="border:none"><b>Report version</b></td>
          <td style="border:none">1.0 (Final)</td></tr>
      <tr><td style="border:none"><b>Prepared by</b></td>
          <td style="border:none">&lt;Your Name&gt;, Security Analyst</td></tr>
      <tr><td style="border:none"><b>Overall risk</b></td>
          <td style="border:none">{badge(overall)} &nbsp;Critical issues require immediate action</td></tr>
    </table>
  </div>
</div>

<!-- ================= DOC CONTROL ================= -->
<h2>Document control</h2>
<p><b>Confidentiality.</b> This report contains sensitive security information about
the Finwise application and is classified <b>Confidential</b>. It is intended solely
for authorised recipients. Do not redistribute without the owner's consent.</p>
<p><b>Authorisation &amp; ethics.</b> Finwise is a purpose-built, intentionally
vulnerable application used as a controlled laboratory target. All testing was
performed against a local instance owned by the tester, within an agreed scope and
with explicit authorisation. No third-party systems or real customer data were
involved. The techniques here are for defensive learning and must only be used
against systems you own or are explicitly permitted to test.</p>

<table>
<tr><th>Version</th><th>Date</th><th>Author</th><th>Notes</th></tr>
<tr><td>0.1</td><td>22 Nov 2026</td><td>&lt;Your Name&gt;</td><td>Draft - findings captured</td></tr>
<tr><td>0.9</td><td>26 Nov 2026</td><td>&lt;Your Name&gt;</td><td>Internal QA review</td></tr>
<tr><td>1.0</td><td>{REPORT_DATE}</td><td>&lt;Your Name&gt;</td><td>Final issue</td></tr>
</table>

<h2 style="margin-top:14px">Contents</h2>
<ol class="toc">
  <li>Executive summary</li>
  <li>Risk rating methodology</li>
  <li>Scope and rules of engagement</li>
  <li>Methodology and tools</li>
  <li>Summary of findings</li>
  <li>Detailed findings (FW-01 to FW-15)</li>
  <li>Exploit chain: stored XSS to administrator account takeover</li>
  <li>Strategic recommendations</li>
  <li>Conclusion and retest guidance</li>
  <li>Appendix A - CVSS vectors &middot; Appendix B - Evidence index &middot; Appendix C - Tooling</li>
</ol>

<!-- ================= 1. EXEC SUMMARY ================= -->
<div class="pgbreak"></div>
<h2>1. Executive summary</h2>
<p>This report presents the results of a penetration test of the Finwise web
application, a customer-facing banking platform. The objective was to identify
security weaknesses that could affect the confidentiality, integrity or availability
of the application and its customer data, and to provide prioritised, actionable
remediation guidance.</p>

<p>The assessment identified <b>{total} vulnerabilities</b>, including
<b>{counts['Critical']} critical</b> and <b>{counts['High']} high</b>-severity issues.
The application's security posture is <b>poor</b>: multiple independent flaws each
allow full administrative compromise, and several can be chained to take over accounts
and exfiltrate all customer data. <b>The most serious issues are exploitable remotely,
without credentials, and without user interaction.</b> We assess the overall risk as
<b>Critical</b> and recommend the critical and high findings be remediated before any
further exposure of the application.</p>

<div style="margin:10px 0">
  <span class="kpi"><span class="n" style="color:{SEV_COLOR['Critical']}">{counts['Critical']}</span>Critical</span>
  <span class="kpi"><span class="n" style="color:{SEV_COLOR['High']}">{counts['High']}</span>High</span>
  <span class="kpi"><span class="n" style="color:{SEV_COLOR['Medium']}">{counts['Medium']}</span>Medium</span>
  <span class="kpi"><span class="n" style="color:{SEV_COLOR['Low']}">{counts['Low']}</span>Low</span>
</div>
<figure><img src="file://{MEDIA}/chart_severity.png" style="max-width:82%"></figure>

<h4>Key risks in business terms</h4>
<ul>
  <li><b>Anyone can log in as the administrator.</b> A SQL injection flaw in the login
      page (FW-01) and a forgeable session token (FW-02, FW-04) each grant full admin
      access with no password.</li>
  <li><b>All customer data is exposed.</b> Administrative access and broken access
      controls (FW-03, FW-09, FW-10) disclose every customer's name, email, Social
      Security Number and balance - a reportable data breach.</li>
  <li><b>Customer accounts can be hijacked.</b> A stored cross-site scripting flaw
      (FW-06) lets an attacker take over a staff/admin session simply by submitting a
      support ticket (full chain in Section 7).</li>
  <li><b>The internal network is reachable.</b> A server-side request forgery flaw
      (FW-05) lets the application be used to reach internal services and cloud
      metadata, risking wider environment compromise.</li>
</ul>

<p><b>Positive note.</b> The issues are well-understood, map cleanly to the OWASP Top
10, and have standard, low-cost fixes (parameterised queries, a vetted JWT library,
server-side authorisation, output encoding and secure defaults). A focused remediation
effort can materially improve the posture quickly.</p>

<!-- ================= 2. METHODOLOGY RATING ================= -->
<div class="pgbreak"></div>
<h2>2. Risk rating methodology</h2>
<p>Each finding is scored using the <b>Common Vulnerability Scoring System v3.1
(CVSS)</b> base metrics, which produce a 0.0-10.0 score from factors such as attack
vector, complexity, privileges required, user interaction and the impact to
confidentiality, integrity and availability. Scores map to qualitative severity bands
as follows:</p>
<table>
<tr><th>Severity</th><th>CVSS range</th><th>Expected response</th></tr>
<tr><td>{badge('Critical')}</td><td>9.0 - 10.0</td><td>Fix immediately; treat as incident-level priority</td></tr>
<tr><td>{badge('High')}</td><td>7.0 - 8.9</td><td>Remediate urgently (days)</td></tr>
<tr><td>{badge('Medium')}</td><td>4.0 - 6.9</td><td>Remediate in the normal cycle (weeks)</td></tr>
<tr><td>{badge('Low')}</td><td>0.1 - 3.9</td><td>Address as hygiene / defence-in-depth</td></tr>
</table>
<p class="note">Scores reflect base metrics against this standalone target. In a
production environment, environmental and temporal factors (exposure, data
sensitivity, available exploits) would be applied and could raise several ratings
further - the SQL injection and token-forgery issues in particular.</p>

<!-- ================= 3. SCOPE ================= -->
<h2>3. Scope and rules of engagement</h2>
<table>
<tr><th style="width:34%">Item</th><th>Detail</th></tr>
<tr><td><b>In scope</b></td><td>The Finwise web application and its HTTP API at
    <code>http://127.0.0.1:5000</code> (all routes), and its backing SQLite database.</td></tr>
<tr><td><b>Out of scope</b></td><td>The underlying host OS, denial-of-service testing,
    social engineering, and any third-party service.</td></tr>
<tr><td><b>Assessment type</b></td><td>Grey-box: tester held standard low-privileged
    user accounts and had access to the application source for verification.</td></tr>
<tr><td><b>Test accounts</b></td><td><code>alice</code>, <code>bob</code>,
    <code>carol</code> (standard users); an attacker-registered account.</td></tr>
<tr><td><b>Authorisation</b></td><td>Testing performed by the system owner against a
    local instance; destructive actions avoided; data changes limited to test
    records.</td></tr>
<tr><td><b>Window</b></td><td>{ENGAGEMENT}</td></tr>
</table>

<!-- ================= 4. METHODOLOGY ================= -->
<h2>4. Methodology and tools</h2>
<p>Testing followed a structured, manual-led methodology aligned to the <b>OWASP Web
Security Testing Guide (WSTG)</b> and the <b>OWASP Top 10 (2021)</b>, across these
phases:</p>
<ol>
  <li><b>Reconnaissance &amp; mapping</b> - enumerate routes, parameters, session
      mechanics and trust boundaries.</li>
  <li><b>Authentication &amp; session analysis</b> - inspect login logic, token
      structure (JWT) and session handling.</li>
  <li><b>Authorisation testing</b> - probe for IDOR and missing function-level access
      control by manipulating identifiers and roles.</li>
  <li><b>Input-handling / injection testing</b> - test every parameter for SQL
      injection and cross-site scripting using Burp Repeater/Intruder and manual
      payloads.</li>
  <li><b>Server-side &amp; configuration testing</b> - SSRF, error handling, debug
      exposure and response headers.</li>
  <li><b>Exploitation &amp; chaining</b> - safely demonstrate real-world impact,
      including a full account-takeover chain.</li>
  <li><b>Reporting</b> - score with CVSS v3.1 and provide developer-focused fixes.</li>
</ol>
<table><tr><th style="width:30%">Tool</th><th>Purpose</th></tr>{tool_rows}</table>

<!-- ================= 5. SUMMARY TABLE ================= -->
<div class="pgbreak"></div>
<h2>5. Summary of findings</h2>
<p>{total} findings were identified across {len(set(f['owasp'].split(':')[0] for f in FINDINGS))}
OWASP Top 10 categories. The table is ordered by severity.</p>
<table>
<tr><th>ID</th><th>Finding</th><th>OWASP</th><th style="text-align:center">Severity</th>
    <th style="text-align:center">CVSS</th></tr>
{sum_rows}
</table>
<figure><img src="file://{MEDIA}/chart_owasp.png" style="max-width:88%"></figure>

<!-- ================= 6. DETAILED FINDINGS ================= -->
<div class="pgbreak"></div>
<h2>6. Detailed findings</h2>
{detail}

<!-- ================= 7. EXPLOIT CHAIN ================= -->
<div class="pgbreak"></div>
<h2>7. Exploit chain: stored XSS to administrator account takeover</h2>
<p>Individually serious, several findings combine into a single high-impact attack
that needs only a low-privileged account and one support ticket. This demonstrates
why the issues must be judged together, not in isolation.</p>
<table>
<tr><th style="width:8%">Step</th><th>Action</th><th>Finding(s)</th></tr>
<tr><td><b>1</b></td><td>Attacker registers a normal customer account (no approval
    required; no password policy).</td><td>FW-08</td></tr>
<tr><td><b>2</b></td><td>Attacker submits a support ticket whose body contains a stored
    XSS payload that reads <code>document.cookie</code> and sends it to an
    attacker-controlled server.</td><td>FW-06</td></tr>
<tr><td><b>3</b></td><td>An administrator opens the support inbox. The payload executes
    in the admin's browser because the message is rendered unescaped and no CSP is
    present.</td><td>FW-06, FW-15</td></tr>
<tr><td><b>4</b></td><td>The admin's <code>session_token</code> is readable by script
    (cookie is not HttpOnly) and is exfiltrated to the attacker.</td><td>FW-15</td></tr>
<tr><td><b>5</b></td><td>The attacker replays the stolen token and operates as the
    administrator - reading every customer's PII and balances via the admin panel and
    IDOR APIs.</td><td>FW-03, FW-09, FW-10</td></tr>
</table>
<p><b>Independent takeover paths.</b> Even without any admin interaction, the same
outcome is reachable directly: forge an <code>alg:none</code> admin token (FW-02) or
crack the weak JWT secret (FW-04); or bypass login entirely with SQL injection (FW-01).
The existence of multiple independent paths to full compromise is what drives the
overall <b>Critical</b> rating.</p>
<figure><img src="file://{MEDIA}/shot_stored_xss.png" style="max-width:85%">
<figcaption>Step 3 - attacker-supplied script executing inside the administrator's
support inbox.</figcaption></figure>

<!-- ================= 8. RECOMMENDATIONS ================= -->
<div class="pgbreak"></div>
<h2>8. Strategic recommendations</h2>
<p>Beyond the per-finding fixes, the following programme-level actions address the root
causes and prevent recurrence:</p>
<ol>
  <li><b>Eliminate injection by construction.</b> Mandate parameterised queries and
      an ORM; forbid string-built SQL in code review and with static analysis.</li>
  <li><b>Adopt a vetted authentication/session library.</b> Replace hand-rolled JWT
      handling; pin algorithms, use strong secrets from a secrets manager, and set
      secure cookie flags by default.</li>
  <li><b>Enforce authorisation centrally.</b> Deny by default; derive identity and role
      server-side on every request; add automated access-control tests for IDOR.</li>
  <li><b>Encode output everywhere and deploy a strict CSP.</b> Treat all user input as
      untrusted on render; never bypass template auto-escaping.</li>
  <li><b>Harden configuration.</b> Disable debug in shared environments, add security
      headers, remove default credentials, and add rate limiting and MFA for admins.</li>
  <li><b>Protect data at rest.</b> Migrate password storage to Argon2id; minimise and
      mask sensitive fields (e.g. SSNs) in API responses.</li>
  <li><b>Shift security left.</b> Add SAST/DAST and dependency scanning to CI, and
      threat-model new features before build.</li>
</ol>

<!-- ================= 9. CONCLUSION ================= -->
<h2>9. Conclusion and retest guidance</h2>
<p>Finwise currently carries unacceptable risk for a financial application: multiple
critical, independently-exploitable paths lead to full administrative compromise and
disclosure of all customer data. The underlying weaknesses are, however, classic and
well-documented, and every finding has a standard remediation. We recommend fixing all
critical and high findings as a priority, followed by the medium and low items.</p>
<p>A <b>retest</b> should be scheduled once remediation is complete. Each finding should
be re-exercised using the steps in Section 6 and the saved request/response evidence
(Appendix B) to confirm closure and check for regressions or incomplete fixes.</p>

<!-- ================= APPENDICES ================= -->
<div class="pgbreak"></div>
<h2>Appendix A - CVSS v3.1 vectors</h2>
<table><tr><th>ID</th><th>Vector</th><th style="text-align:center">Score</th>
<th style="text-align:center">Severity</th></tr>{cvss_rows}</table>

<h2 style="margin-top:16px">Appendix B - Evidence index</h2>
<p>Raw HTTP request/response captures are provided alongside this report in
<code>evidence/http-pairs/</code>. These are the portable equivalent of saved Burp
Suite items and can be replayed to reproduce each finding.</p>
<table><tr><th style="width:26%">Evidence file</th><th>Contents</th><th>Finding</th></tr>
{ev_rows}</table>
<p class="note">The raw captures above can be imported and replayed in Burp Suite.
A step-by-step Burp recreation guide (<code>evidence/burp-recreation-guide.md</code>)
and a shot-by-shot screen-recording script (<code>media/recording-script.md</code>) are
included so the tester can generate the Burp project file and the 2-3 minute exploit
recording against their own instance.</p>

<h2 style="margin-top:16px">Appendix C - Tooling</h2>
<table><tr><th style="width:30%">Tool</th><th>Purpose</th></tr>{tool_rows}</table>

<div class="classbar" style="margin-top:20px">CONFIDENTIAL - END OF REPORT</div>
</body></html>
"""

out = os.path.join(HERE, "finwise-pentest-report.html")
with open(out, "w") as fh:
    fh.write(HTML)
print("wrote", out, f"({len(HTML)} bytes)")
print(f"findings: {total}  critical={counts['Critical']} high={counts['High']} "
      f"medium={counts['Medium']} low={counts['Low']}")
