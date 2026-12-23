# -*- coding: utf-8 -*-
"""Render finwise-pentest-report.html -> numbered PDF.
Pipeline: wkhtmltopdf (base) -> reportlab/pypdf footer+page-number overlay.
Run:  python3 build_report.py && python3 render_pdf.py
"""
import io, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
HTML = os.path.join(HERE, "finwise-pentest-report.html")
BASE = os.path.join(HERE, "finwise-base.pdf")
OUT = os.path.join(HERE, "finwise-pentest-report.pdf")

subprocess.run([
    "wkhtmltopdf", "--enable-local-file-access", "--background", "--encoding", "utf-8",
    "--margin-top", "16", "--margin-bottom", "20", "--margin-left", "14",
    "--margin-right", "14", HTML, BASE,
], check=True)

from pypdf import PdfReader, PdfWriter
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor

base = PdfReader(BASE)
n = len(base.pages)
W, H = 595.0, 842.0

def overlay(i, total):
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(W, H))
    c.setFont("Helvetica", 7.5); c.setFillColor(HexColor("#8a8a8a"))
    c.setStrokeColor(HexColor("#cfd6e0")); c.setLineWidth(0.4); c.line(40, 30, W-40, 30)
    c.drawString(40, 20, "Finwise Penetration Test Report  —  CONFIDENTIAL")
    c.drawRightString(W-40, 20, f"Page {i} of {total}")
    c.save(); buf.seek(0)
    return PdfReader(buf).pages[0]

w = PdfWriter()
for i, page in enumerate(base.pages, 1):
    page.merge_page(overlay(i, n)); w.add_page(page)
w.add_metadata({
    "/Title": "Finwise Web Application - Penetration Test Report",
    "/Author": "Security Analyst",
    "/Subject": "Web application penetration test (OWASP Top 10)",
    "/Keywords": "pentest, OWASP, CVSS, web application security",
})
with open(OUT, "wb") as fh:
    w.write(fh)
os.remove(BASE)
print(f"wrote {OUT} ({n} numbered pages)")
