from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
import json
import os
import hmac
import re
import secrets
import sqlite3
import string
import csv
import difflib
from collections import Counter

from fastapi import FastAPI, HTTPException, UploadFile, File, Header, Depends
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from dotenv import load_dotenv

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")
STATIC = BASE / "static"
UPLOADS = BASE / "evidence_uploads"
UPLOADS.mkdir(exist_ok=True)
DB = BASE / "phishing_cyber_fraud.db"
MAX_UPLOAD = 5 * 1024 * 1024
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ChangeMe-123!")
ANALYST_USERNAME = os.environ.get("ANALYST_USERNAME", "analyst")
ANALYST_PASSWORD = os.environ.get("ANALYST_PASSWORD", "AnalystDemo-123!")
ADMIN_TOKENS = {}
ML_PIPELINE = None
ML_LOAD_ATTEMPTED = False
ALLOWED_EXT = {".png", ".jpg", ".jpeg", ".webp"}

def conn_db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    with conn_db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            input_preview TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            findings_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            result_json TEXT
        );
        CREATE TABLE IF NOT EXISTS incidents(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            public_id TEXT UNIQUE NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            evidence_file TEXT,
            status TEXT NOT NULL DEFAULT 'Submitted',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """)
        scan_cols = {row[1] for row in c.execute("PRAGMA table_info(scans)").fetchall()}
        if "result_json" not in scan_cols:
            c.execute("ALTER TABLE scans ADD COLUMN result_json TEXT")
        if c.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0:
            demo = [
                ("SMS", "Your account will be blocked. Verify now at http://secure-bank-login.example.test", 85, "Critical",
                 ["Urgent threat or deadline", "Link uses plain HTTP", "Message requests account verification"]),
                ("URL", "http://paypaI-security.example.test/login", 72, "High",
                 ["URL uses plain HTTP", "Domain may imitate a known brand", "Login-related path"]),
                ("Email", "Your package delivery is delayed. Track your parcel using the official courier app.", 8, "Low",
                 ["No strong phishing indicators found by current rules"]),
            ]
            for typ, preview, score, level, findings in demo:
                c.execute("INSERT INTO scans(scan_type,input_preview,risk_score,risk_level,findings_json,created_at) VALUES(?,?,?,?,?,?)",
                          (typ, preview, score, level, json.dumps(findings), datetime.now().strftime("%Y-%m-%d %H:%M")))
        if c.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0:
            now = datetime.now().strftime("%Y-%m-%d %H:%M")
            c.execute("INSERT INTO incidents(public_id,category,description,evidence_file,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                      ("CR-DEMO01", "SMS scam", "Demo incident: suspicious payment verification SMS.", None, "Under Review", now, now))

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(title="Detecting Phishing and Cyber Fraud", description="Explainable phishing and cyber-fraud detection prototype", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")

class ScanRequest(BaseModel):
    scan_type: str = Field(pattern="^(URL|SMS|Email)$")
    content: str = Field(min_length=3, max_length=12000)

class IncidentRequest(BaseModel):
    category: str = Field(min_length=2, max_length=60)
    description: str = Field(min_length=10, max_length=3000)

class StatusRequest(BaseModel):
    status: str = Field(pattern="^(Submitted|Under Review|Resolved|Closed)$")

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?)""")
URGENCY = [
    (re.compile(r"\b(account|card|wallet|bank).{0,35}\b(suspend|blocked|freeze|closed|disabled)\b", re.I), 22, "Threat of account suspension or blocking"),
    (re.compile(r"\b(urgent|immediately|within \d+ hours?|act now|last warning|final notice|expire today)\b", re.I), 14, "Urgent or pressure-based wording"),
    (re.compile(r"\b(otp|one[- ]time password|password|pin|cvv|bank details|card details|login credentials)\b", re.I), 22, "Requests or mentions sensitive credentials/payment information"),
    (re.compile(r"\b(prize|won|winner|lottery|free gift|claim your reward)\b", re.I), 13, "Unexpected prize or reward claim"),
    (re.compile(r"\b(pay now|send money|transfer funds|processing fee|refund pending|kyc update|verify your account)\b", re.I), 18, "Payment, KYC or account-verification request"),
    (re.compile(r"\b(remote access|install this app|screen sharing)\b", re.I), 18, "Request for remote access or app installation"),
    (re.compile(r"\b(ceo|manager|police|customs|income tax|bank officer|support team)\b", re.I), 5, "Message claims authority or an official identity; verify independently"),
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}
BRANDS = ["paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook", "instagram", "whatsapp", "sbi", "hdfc", "icici", "paytm", "phonepe", "gpay", "rupay", "fedex", "dhl"]

def extract_urls(text):
    return [m.group(1).rstrip(".,);!?]") for m in URL_RE.finditer(text)]

def inspect_url(raw):
    candidate = raw.strip().rstrip(".,);!?]")
    if candidate.lower().startswith("www."):
        candidate = "http://" + candidate
    elif not re.match(r"(?i)^https?://", candidate):
        candidate = "http://" + candidate
    try:
        p = urlparse(candidate)
        host = (p.hostname or "").lower().strip(".")
    except Exception:
        return 25, ["URL could not be parsed safely"]
    score, reasons = 0, []
    if p.scheme.lower() != "https":
        score += 12
        reasons.append("URL does not use HTTPS")
    if not host or "." not in host:
        score += 18
        reasons.append("Domain format looks unusual")
    if host.startswith("xn--") or ".xn--" in host:
        score += 18
        reasons.append("Internationalized/punycode domain can conceal look-alike characters")
    if re.search(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        score += 20
        reasons.append("URL uses an IP address instead of a typical domain name")
    if "@" in candidate.split("://", 1)[-1].split("/", 1)[0]:
        score += 22
        reasons.append("URL contains an @ sign in its authority section")
    if len(host) > 35 or host.count("-") >= 3:
        score += 10
        reasons.append("Long or heavily hyphenated domain")
    if host in SHORTENERS:
        score += 18
        reasons.append("URL uses a link-shortening service, hiding the final destination")
    labels = host.split(".")
    if len(labels) >= 4:
        score += 8
        reasons.append("Domain has several subdomain levels")
    if len(host) > 60:
        score += 10
        reasons.append("Very long hostname can conceal the actual registrable domain")
    if host.count(".") >= 3 and any(b in host for b in BRANDS):
        score += 8
        reasons.append("Brand-like text appears in a deep subdomain; inspect the registrable domain")
    # Compare individual hostname labels against known brands for common one-character typos.
    for label in labels[:-1]:
        compact = re.sub(r"[^a-z0-9]", "", label.lower())
        for brand in BRANDS:
            if compact == brand:
                continue
            if len(brand) >= 5 and abs(len(compact) - len(brand)) <= 1 and difflib.SequenceMatcher(None, compact, brand).ratio() >= 0.80:
                score += 18
                reasons.append(f"Hostname label '{label}' resembles known brand '{brand}' (possible look-alike domain)")
                break
        else:
            continue
        break
    if re.search(r"%[0-9a-fA-F]{2}", candidate):
        score += 8
        reasons.append("URL contains percent-encoded characters that may obscure its meaning")
    if candidate.count("@") > 0:
        score += 10
        reasons.append("URL includes an at-sign that may make the destination harder to read")
    if re.search(r"(?:login|verify|secure|account|update|wallet|payment)[-_].{0,20}(?:login|verify|secure|account|update)", host):
        score += 10
        reasons.append("Hostname combines multiple account or authentication terms")
    tld = labels[-1] if labels else ""
    if tld in {"zip", "mov", "top", "click", "work", "support", "country"}:
        score += 6
        reasons.append(f"The .{tld} top-level domain is sometimes used in suspicious campaigns; verify independently")
    path = (p.path + " " + p.query).lower()
    if any(k in path for k in ("login", "verify", "secure", "update", "account", "payment", "wallet")):
        score += 10
        reasons.append("URL path includes login, verification or payment-related wording")
    return min(score, 100), reasons

def optional_ml_signal(content):
    """Return a secondary experimental ML signal when ml_model.joblib exists."""
    global ML_PIPELINE, ML_LOAD_ATTEMPTED
    model_path = BASE / "ml_model.joblib"
    if not model_path.exists():
        return None
    try:
        if not ML_LOAD_ATTEMPTED:
            import joblib
            ML_PIPELINE = joblib.load(model_path)
            ML_LOAD_ATTEMPTED = True
        if ML_PIPELINE is None:
            return None
        prediction = str(ML_PIPELINE.predict([content])[0])
        probs = ML_PIPELINE.predict_proba([content])[0]
        classes = list(ML_PIPELINE.classes_)
        probability = float(probs[classes.index(prediction)])
        return {"prediction": prediction, "confidence_percent": round(probability * 100),
                "note": "Experimental TF-IDF/logistic-regression baseline trained on a small hand-written demo dataset; use only as a secondary signal."}
    except Exception:
        return None

def assess(scan_type, content):
    score = 0
    findings = []
    urls = extract_urls(content)
    if not urls and scan_type == "URL":
        findings.append("No recognizable URL found; verify that the input is complete")
        score += 12
    for u in urls[:10]:
        s, reasons = inspect_url(u)
        score = max(score, s) if scan_type == "URL" else min(100, score + min(s, 30))
        for reason in reasons:
            label = f"{reason} ({u[:100]})"
            if label not in findings:
                findings.append(label)
    for pattern, points, reason in URGENCY:
        if pattern.search(content):
            score += points
            findings.append(reason)
    if re.search(r"\b(otp|cvv|pin|password|bank account|card number)\b", content, re.I) and re.search(r"\b(send|share|reply|enter|submit|confirm|provide|click)\b", content, re.I):
        score += 16
        findings.append("Sensitive information appears to be requested through a message or link")
    if re.search(r"\b(official support|customer care|police|income tax|bank officer)\b", content, re.I) and re.search(r"\b(call|contact|whatsapp|reply)\b", content, re.I):
        score += 7
        findings.append("Message directs the recipient to contact a claimed authority or support channel")
    score = min(100, score)
    if score >= 75: level = "Critical"
    elif score >= 50: level = "High"
    elif score >= 25: level = "Medium"
    else: level = "Low"
    if not findings:
        findings.append("No strong warning indicators matched the current detection rules")
    advice = {
        "Critical": ["Do not open the link or reply.", "Never share OTPs, passwords, PINs or CVV.", "Verify through the organisation's official app or a number you already trust."],
        "High": ["Avoid interacting until independently verified.", "Check the sender and domain carefully.", "If money or credentials are involved, contact your bank using its official channel."],
        "Medium": ["Pause and verify the sender and destination domain.", "Do not download attachments or enter personal information until confident."],
        "Low": ["No strong indicators were found, but this is not proof of safety.", "Verify unexpected requests using an independent official channel."]
    }[level]
    result = {"risk_score": score, "risk_level": level, "findings": findings, "advice": advice,
              "urls_found": urls[:10], "disclaimer": "Heuristic screening only; not a guarantee. URLs are analyzed as text and are never opened or fetched."}
    ml_signal = optional_ml_signal(content)
    if ml_signal:
        result["ml_signal"] = ml_signal
    return result

def save_scan(scan_type, content, result):
    preview = content[:260]
    with conn_db() as c:
        cur = c.execute("INSERT INTO scans(scan_type,input_preview,risk_score,risk_level,findings_json,created_at,result_json) VALUES(?,?,?,?,?,?,?)",
                        (scan_type, preview, result["risk_score"], result["risk_level"], json.dumps(result["findings"]), datetime.now().strftime("%Y-%m-%d %H:%M"), json.dumps(result, ensure_ascii=False)))
        return cur.lastrowid

@app.get("/")
def home():
    return FileResponse(STATIC / "index.html")

@app.get("/api/health")
def health():
    return {"status": "ok", "application": "Detecting Phishing and Cyber Fraud"}

@app.post("/api/scan")
def scan(req: ScanRequest):
    result = assess(req.scan_type, req.content)
    result["scan_id"] = save_scan(req.scan_type, req.content, result)
    return result

@app.post("/api/scan-image")
async def scan_image(file: UploadFile = File(...)):
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in ALLOWED_EXT:
        raise HTTPException(400, "Upload a PNG, JPG, JPEG or WEBP screenshot.")
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "Image must be 5 MB or smaller.")
    try:
        from PIL import Image
        import io
        image = Image.open(io.BytesIO(data))
        image.verify()
        image = Image.open(io.BytesIO(data)).convert("RGB")
    except Exception:
        raise HTTPException(400, "File is not a valid supported image.")
    try:
        import pytesseract
        extracted = pytesseract.image_to_string(image).strip()
    except Exception:
        raise HTTPException(503, "OCR is not configured. Install Tesseract OCR and make sure it is on PATH, then retry. Text scanning still works without OCR.")
    if not extracted:
        raise HTTPException(422, "No readable text found in screenshot. Try a clearer image or use the text scanner.")
    result = assess("SMS", extracted)
    result["scan_type"] = "Screenshot OCR"
    result["extracted_text"] = extracted[:5000]
    result["scan_id"] = save_scan("Screenshot OCR", extracted, result)
    return result

@app.get("/api/incidents")
def incidents():
    with conn_db() as c:
        rows = c.execute("SELECT public_id,category,status,created_at,updated_at FROM incidents ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]

@app.post("/api/incidents", status_code=201)
def create_incident(req: IncidentRequest):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    public_id = "CR-" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(8))
    with conn_db() as c:
        c.execute("INSERT INTO incidents(public_id,category,description,status,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                  (public_id, req.category, req.description.strip(), "Submitted", now, now))
    write_audit("public-user", "public", "incident_created", f"{public_id} category={req.category[:60]}")
    return {"public_id": public_id, "status": "Submitted", "created_at": now}

@app.post("/api/incidents/with-evidence", status_code=201)
async def create_incident_with_evidence(category: str, description: str, file: UploadFile = File(...)):
    if len(category.strip()) < 2 or len(description.strip()) < 10:
        raise HTTPException(400, "Category and a description of at least 10 characters are required.")
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in ALLOWED_EXT:
        raise HTTPException(400, "Evidence must be a PNG, JPG, JPEG or WEBP image.")
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "Evidence image must be 5 MB or smaller.")
    try:
        from PIL import Image
        import io
        img = Image.open(io.BytesIO(data))
        img.verify()
    except Exception:
        raise HTTPException(400, "Evidence is not a valid supported image.")
    stored = secrets.token_hex(16) + suffix
    (UPLOADS / stored).write_bytes(data)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    public_id = "CR-" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(8))
    with conn_db() as c:
        c.execute("INSERT INTO incidents(public_id,category,description,evidence_file,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                  (public_id, category.strip()[:60], description.strip()[:3000], stored, "Submitted", now, now))
    write_audit("public-user", "public", "incident_created_with_evidence", f"{public_id} category={category[:60]}")
    return {"public_id": public_id, "status": "Submitted", "created_at": now, "evidence_saved": True}

@app.get("/api/incidents/{public_id}")
def track_incident(public_id: str):
    with conn_db() as c:
        row = c.execute("SELECT public_id,category,status,created_at,updated_at FROM incidents WHERE public_id=?", (public_id,)).fetchone()
    if not row:
        raise HTTPException(404, "No report found for that ID.")
    return dict(row)

def write_audit(actor: str, role: str, action: str, details: str = ""):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with conn_db() as c:
        c.execute("INSERT INTO audit_logs(actor,role,action,details,created_at) VALUES(?,?,?,?,?)",
                  (actor, role, action[:100], details[:500], now))

@app.post("/api/admin/login")
def admin_login(payload: dict):
    username = str(payload.get("username", "admin")).strip()[:80]
    password = str(payload.get("password", ""))
    role = None
    if hmac.compare_digest(username, ADMIN_USERNAME) and hmac.compare_digest(password, ADMIN_PASSWORD):
        role = "admin"
    elif hmac.compare_digest(username, ANALYST_USERNAME) and hmac.compare_digest(password, ANALYST_PASSWORD):
        role = "analyst"
    if role is None:
        write_audit(username or "unknown", "anonymous", "login_failed", "Invalid username/password")
        raise HTTPException(401, "Incorrect username or password.")
    token = secrets.token_urlsafe(32)
    ADMIN_TOKENS[token] = {"username": username, "role": role, "created_at": datetime.now().isoformat(timespec="seconds")}
    write_audit(username, role, "login_success", "Authenticated to local demo")
    return {"access_token": token, "token_type": "bearer", "role": role, "username": username,
            "message": "Local demo session started. Configure environment credentials before sharing."}

def current_user(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Login required.")
    token = authorization.split(" ", 1)[1]
    user = ADMIN_TOKENS.get(token)
    if not user:
        raise HTTPException(401, "Session is invalid or expired. Log in again.")
    return user

def require_admin(user: dict = Depends(current_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "Admin role required for this action.")
    return user

def require_staff(user: dict = Depends(current_user)):
    if user["role"] not in {"admin", "analyst"}:
        raise HTTPException(403, "Staff role required.")
    return user

@app.get("/api/dashboard/summary")
def public_dashboard_summary():
    # Minimal aggregate data for the public overview; detailed admin endpoints require login.
    with conn_db() as c:
        scans = c.execute("SELECT COUNT(*) total, SUM(CASE WHEN risk_level IN ('High','Critical') THEN 1 ELSE 0 END) high FROM scans").fetchone()
        incidents = c.execute("SELECT COUNT(*) total, SUM(CASE WHEN status='Resolved' THEN 1 ELSE 0 END) resolved FROM incidents").fetchone()
    return {"total_scans": int(scans["total"] or 0), "high_scans": int(scans["high"] or 0),
            "total_incidents": int(incidents["total"] or 0), "resolved_incidents": int(incidents["resolved"] or 0)}

@app.get("/api/admin/summary")
def admin_summary(user: dict = Depends(require_staff)):
    with conn_db() as c:
        totals = c.execute("SELECT COUNT(*) total, SUM(CASE WHEN status='Submitted' THEN 1 ELSE 0 END) submitted, SUM(CASE WHEN status='Under Review' THEN 1 ELSE 0 END) under_review, SUM(CASE WHEN status='Resolved' THEN 1 ELSE 0 END) resolved FROM incidents").fetchone()
        risk = c.execute("SELECT risk_level,COUNT(*) count FROM scans GROUP BY risk_level").fetchall()
        types = c.execute("SELECT scan_type,COUNT(*) count FROM scans GROUP BY scan_type").fetchall()
        cats = c.execute("SELECT category,COUNT(*) count FROM incidents GROUP BY category ORDER BY count DESC").fetchall()
        recent = c.execute("SELECT public_id,category,status,created_at FROM incidents ORDER BY id DESC LIMIT 8").fetchall()
    return {"incidents": {k: int(totals[k] or 0) for k in ("total","submitted","under_review","resolved")},
            "risk_breakdown": [dict(r) for r in risk], "scan_types": [dict(r) for r in types],
            "categories": [dict(r) for r in cats], "recent_incidents": [dict(r) for r in recent]}

@app.patch("/api/admin/incidents/{public_id}")
def update_incident(public_id: str, req: StatusRequest, user: dict = Depends(require_admin)):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    with conn_db() as c:
        cur = c.execute("UPDATE incidents SET status=?,updated_at=? WHERE public_id=?", (req.status, now, public_id))
        if cur.rowcount == 0:
            raise HTTPException(404, "Report not found.")
        row = c.execute("SELECT public_id,status,updated_at FROM incidents WHERE public_id=?", (public_id,)).fetchone()
    write_audit(user["username"], user["role"], "incident_status_updated", f"{public_id} -> {req.status}")
    return dict(row)

@app.get("/api/admin/scans")
def admin_scans(user: dict = Depends(require_staff)):
    with conn_db() as c:
        rows = c.execute("SELECT id,scan_type,input_preview,risk_score,risk_level,created_at FROM scans ORDER BY id DESC LIMIT 100").fetchall()
    return [dict(r) for r in rows]


@app.get("/api/scans")
def scan_history(q: str = "", scan_type: str = "", risk_level: str = "", limit: int = 100):
    """Local scan history with simple search and filters; previews only, no full content."""
    limit = max(1, min(limit, 300))
    clauses, params = [], []
    if q.strip():
        clauses.append("(input_preview LIKE ? OR scan_type LIKE ?)")
        term = "%" + q.strip()[:100] + "%"
        params.extend([term, term])
    if scan_type.strip() and scan_type.upper() != "ALL":
        clauses.append("scan_type = ?")
        params.append(scan_type[:40])
    if risk_level.strip() and risk_level.lower() != "all":
        clauses.append("risk_level = ?")
        params.append(risk_level.title()[:20])
    sql = "SELECT id,scan_type,input_preview,risk_score,risk_level,created_at FROM scans"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with conn_db() as c:
        rows = c.execute(sql, params).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/scans/{scan_id}/report.pdf")
def scan_pdf_report(scan_id: int):
    """Generate a PDF report for one saved scan."""
    with conn_db() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Scan not found.")
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.lib.units import mm
        import io
        result = json.loads(row["result_json"] or "{}")
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm, topMargin=18*mm, bottomMargin=18*mm)
        styles = getSampleStyleSheet()
        story = [Paragraph("Detecting Phishing and Cyber Fraud", styles["Title"]),
                 Paragraph("Saved Scan Report · Educational prototype", styles["Heading2"]), Spacer(1, 8)]
        meta = [["Scan ID", str(row["id"])], ["Type", str(row["scan_type"])], ["Date", str(row["created_at"])],
                ["Risk score", f'{row["risk_score"]}/100'], ["Risk level", str(row["risk_level"])]]
        table = Table(meta, colWidths=[38*mm, 125*mm])
        table.setStyle(TableStyle([("BACKGROUND", (0,0), (0,-1), colors.HexColor("#e8eef8")), ("GRID", (0,0), (-1,-1), .4, colors.grey), ("VALIGN", (0,0), (-1,-1), "TOP"), ("PADDING", (0,0), (-1,-1), 6)]))
        story += [table, Spacer(1, 12), Paragraph("Input preview", styles["Heading2"]), Paragraph(str(row["input_preview"]).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), styles["BodyText"]), Spacer(1, 10), Paragraph("Findings", styles["Heading2"])]
        for finding in result.get("findings", json.loads(row["findings_json"] or "[]")):
            safe = str(finding).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            story.append(Paragraph("• " + safe, styles["BodyText"]))
            story.append(Spacer(1, 4))
        story += [Spacer(1, 8), Paragraph("Recommended actions", styles["Heading2"])]
        for advice in result.get("advice", []):
            safe = str(advice).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            story.append(Paragraph("• " + safe, styles["BodyText"]))
        story += [Spacer(1, 14), Paragraph("Disclaimer: This heuristic and experimental ML prototype cannot guarantee that content is safe or malicious. Verify independently. Submitted URLs are analyzed as text and are not opened by this report feature.", styles["Italic"])]
        doc.build(story)
        pdf = buffer.getvalue()
        return Response(content=pdf, media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=scan_report_{scan_id}.pdf"})
    except ImportError:
        raise HTTPException(503, "PDF dependency is not installed. Run pip install -r requirements.txt.")

@app.get("/api/ml/evaluation")
def ml_evaluation(user: dict = Depends(require_staff)):
    dataset = BASE / "evaluation_dataset.csv"
    try:
        with dataset.open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
    except Exception:
        raise HTTPException(500, "Evaluation dataset is missing or unreadable.")
    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    for row in rows:
        pred = "phishing" if assess("SMS", row["text"])["risk_score"] >= 50 else "legitimate"
        actual = row["label"].strip().lower()
        if actual == "phishing" and pred == "phishing": counts["TP"] += 1
        elif actual == "legitimate" and pred == "legitimate": counts["TN"] += 1
        elif actual == "legitimate" and pred == "phishing": counts["FP"] += 1
        elif actual == "phishing" and pred == "legitimate": counts["FN"] += 1
    total = len(rows)
    accuracy = (counts["TP"] + counts["TN"]) / total if total else 0
    precision = counts["TP"] / (counts["TP"] + counts["FP"]) if counts["TP"] + counts["FP"] else 0
    recall = counts["TP"] / (counts["TP"] + counts["FN"]) if counts["TP"] + counts["FN"] else 0
    f1 = 2*precision*recall/(precision+recall) if precision+recall else 0
    return {"samples": total, "accuracy": round(accuracy*100, 2), "precision": round(precision*100, 2),
            "recall": round(recall*100, 2), "f1_score": round(f1*100, 2), "confusion": counts,
            "method": "Rule-based score threshold >= 50, not the ML classifier",
            "warning": "Small hand-written demonstration dataset. These metrics are not representative of real-world performance."}

@app.get("/api/admin/audit-logs")
def audit_logs(limit: int = 100, user: dict = Depends(require_admin)):
    with conn_db() as c:
        rows = c.execute("SELECT id,actor,role,action,details,created_at FROM audit_logs ORDER BY id DESC LIMIT ?", (max(1, min(limit, 300)),)).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/admin/me")
def admin_me(user: dict = Depends(require_staff)):
    return {"username": user["username"], "role": user["role"]}
