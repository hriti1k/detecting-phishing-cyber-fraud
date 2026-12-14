# Detecting Phishing and Cyber Fraud

A local educational web prototype that screens suspicious URLs, SMS/chat messages, email text, and screenshots for phishing/cyber-fraud warning signs. It includes explainable heuristic scoring, an experimental TF-IDF/Logistic Regression signal, incident reporting/tracking, scan history and PDF reports, a cyber-safety quiz, an evaluation dashboard, and role-protected admin insights with audit logs.

## Features

- URL, SMS, and email text scanning; screenshot OCR when Tesseract is installed.
- Explainable 0–100 heuristic risk score, warning findings, and recommended next steps.
- Advanced URL indicators: HTTP, IP-address host, punycode, suspicious `@`, shorteners, deep subdomains, look-alike brand labels, encoded characters, and suspicious hostname/path patterns.
- Optional experimental ML cross-check (`ml_model.joblib`, generated locally using `train_model.py`). The model is a tiny educational baseline, not a production detector.
- Local scan history with query/type/risk filters and a downloadable PDF report for each scan.
- Incident reporting, report ID tracking, status workflow, and aggregate admin insights.
- Cyber-safety quiz with interactive feedback and score.
- Evaluation dashboard for accuracy, precision, recall, F1, and confusion counts on `evaluation_dataset.csv`. This currently evaluates the rule-based threshold, not the ML classifier.
- Admin and analyst roles; admin-only status changes and audit-log access.
- URLs are parsed as text; the application does not automatically open or fetch submitted URLs.

## Requirements

- Windows 10/11
- Python 3.11+ recommended (use a currently supported stable Python release)
- Internet access during first dependency installation
- Optional: Tesseract OCR application for screenshot text extraction

## Run in VS Code (Windows PowerShell)

1. Extract the ZIP and open the `detecting-phishing-cyber-fraud` folder in VS Code.
2. Open **Terminal → New Terminal** and confirm the terminal is in the folder containing `main.py` and `requirements.txt`.
3. Create a virtual environment:

   ```powershell
   py -m venv .venv
   ```

4. Install dependencies:

   ```powershell
   .\.venv\Scripts\python.exe -m pip install --upgrade pip
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

5. Copy `.env.example` to `.env` in the project root. You can edit the demo credentials before running. Example PowerShell command:

   ```powershell
   Copy-Item .env.example .env
   ```

6. Start the app:

   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn main:app --reload
   ```

7. Open `http://127.0.0.1:8000` in a browser. API docs: `http://127.0.0.1:8000/docs`.

If PowerShell blocks `Activate.ps1`, you do not need to activate the venv; run the `.venv\Scripts\python.exe` commands shown above.

## Local demo credentials

The copied `.env.example` defaults are for local demonstration only:

- Admin: username `admin`, password `ChangeMe-123!`
- Analyst: username `analyst`, password `AnalystDemo-123!`

Change these before showing the project to others. `.env` is ignored by Git. Admin can update incident status and view audit logs. Analyst can view admin summary/scan history and evaluation metrics but cannot update incident status or view audit logs.

The local demo sessions are stored in memory and reset when the server restarts. This is a classroom prototype, not production-grade authentication.

## Optional screenshot OCR

Install Tesseract OCR for Windows separately, then ensure its executable is available on `PATH`. Screenshot upload supports PNG, JPG/JPEG, and WEBP up to 5 MB. If OCR is not configured, text-based scans still work.

## Tests and evaluation

Run tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Run the dataset evaluation script:

```powershell
.\.venv\Scripts\python.exe evaluate_dataset.py
```

Train/rebuild the experimental model (optional; the public source archive intentionally omits the serialized binary. Generate it from the included dataset rather than loading untrusted joblib files):

```powershell
.\.venv\Scripts\python.exe train_model.py
```

The bundled dataset contains only a small set of hand-written examples. Evaluation numbers are educational demonstrations and should not be treated as real-world performance estimates. False positives and false negatives are possible.

## Data and privacy

SQLite data is stored in `phishing_cyber_fraud.db`; evidence images are stored in `evidence_uploads/`. Do not submit real passwords, OTPs, bank details, or private evidence to this demo. Scan history previews are available in the local application. Keep the application on localhost unless you have implemented production security, HTTPS, secure session storage, rate limiting, and retention controls.

## Project structure

- `main.py` — FastAPI API, rules, storage, roles, PDF reports, evaluation endpoint
- `static/index.html` — dashboard and feature pages
- `static/style.css` — UI styling
- `static/app.js` — frontend interactions
- `evaluation_dataset.csv` — small labeled educational dataset
- `train_model.py` / `ml_model.joblib` — experimental ML baseline
- `tests/` — automated detection tests
- `PRESENTATION_GUIDE.md` — viva/demo notes

## Limitations

- This is a heuristic and experimental ML prototype, not a guarantee of safety.
- No live URL fetching, redirect-chain inspection, or real-time reputation lookup is performed.
- The evaluation page measures a rule-based threshold on a tiny demo dataset; it does not validate the ML model on a held-out independent dataset.
- Look-alike domain checks are heuristic and may miss attacks or flag legitimate domains.
- Do not deploy publicly or use it for high-stakes decisions without substantial security and model validation work.
