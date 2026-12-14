# Detecting Phishing and Cyber Fraud — College Presentation & Viva

## Suggested 9-slide PPT
1. **Title** — Smart System for Detecting Phishing and Cyber Fraud; Detecting Phishing and Cyber Fraud; student details, college, guide.
2. **Problem statement** — Fraud arrives via URLs, SMS, email and screenshots; users may miss impersonation, urgency, suspicious domains and credential requests.
3. **Objectives** — Multi-format checking, explainable risk levels, practical advice, incident reporting, status tracking, education and privacy-aware aggregate insights.
4. **Proposed solution / modules** — Scanner, detection engine, risk explanation, incident reporting, admin dashboard, safety centre.
5. **System architecture** — Browser UI → FastAPI REST endpoints → validation + heuristic detection engine → SQLite → JSON result to dashboard.
6. **Detection approach** — Parse URL as text; inspect HTTPS, IP hosts, punycode, link shorteners, suspicious subdomains and brand-like strings; scan message for urgency and credential/payment requests; combine weighted rules into a 0–100 score.
7. **Database design** — `scans` stores type, truncated preview, score, level, findings and timestamp. `incidents` stores report ID, category, description, evidence filename, status and timestamps.
8. **Testing and demo** — Test benign and suspicious examples; show explanations, report ID, tracking and admin status update. Discuss false positives and false negatives.
9. **Limitations and future scope** — Add authentication/RBAC, secure evidence retention, threat-intelligence integration with safe server-side controls, validated ML dataset, precision/recall/F1 testing, multi-language support and deployment.

## Opening script
“Good morning respected faculty and friends. My project is Detecting Phishing and Cyber Fraud, a smart system for detecting phishing and cyber fraud. It helps users inspect suspicious URLs, SMS messages and email text without opening the links. The system analyzes warning signs such as urgency, credential requests, look-alike domains and unsafe URL patterns, then provides a risk score with an explanation and practical advice. It also includes incident reporting, report tracking, an admin insights dashboard and a cyber-safety learning centre. The current version uses an explainable Python rule-based engine and SQLite, so its decisions can be demonstrated and tested transparently.”

## Architecture to draw
User
  ↓
HTML + CSS + JavaScript dashboard
  ↓ HTTP / JSON
FastAPI REST API + Pydantic validation
  ↓
Rule-based phishing/fraud detection + risk scoring
  ↓
SQLite database (`scans`, `incidents`)
  ↓
Risk explanation / report status / admin aggregate metrics

Screenshot path: image upload → validation → OCR (Tesseract) → same text-analysis engine.

## Example test cases
1. `https://example.com` → should not receive many URL-risk flags; still explain this is not proof of safety.
2. `http://secure-bank-login.example.test/verify` → HTTP and login/verification wording should be flagged.
3. `Your account will be blocked. Verify now and share your OTP at http://secure-bank-login.example.test` → urgency, credential request and URL indicators should raise the risk.
4. `Your parcel delivery is scheduled for tomorrow. Check the courier app you already use.` → likely fewer matching warning signs.
5. Track a valid incident ID → status appears. Track a fake ID → not-found message.

Do not claim an accuracy percentage without a labeled test set. For evaluation, create a held-out dataset, label legitimate vs phishing samples, record TP/FP/TN/FN, then report precision, recall, F1 and false-positive rate.

## Viva questions
**Q1. What is phishing?**  
A social-engineering attack that tricks people into revealing sensitive information or taking unsafe actions, often through impersonated messages or websites.

**Q2. Why use FastAPI?**  
It provides Python API routes, request validation and automatically generated OpenAPI/Swagger docs.

**Q3. What is a heuristic detector?**  
A system that uses explicit rules and weighted indicators rather than learning from a trained model.

**Q4. What does the risk score mean?**  
It is an internal warning score based on matched rules, not a calibrated probability that the item is malicious.

**Q5. What is a false positive?**  
A legitimate item incorrectly flagged as suspicious.

**Q6. What is a false negative?**  
A malicious item the detector fails to flag.

**Q7. How are URLs handled safely?**  
The prototype parses submitted URL text only and never requests the URL or follows redirects.

**Q8. Why SQLite?**  
It is a lightweight file-based relational database suitable for a local demo without a separate database server.

**Q9. Is screenshot OCR always available?**  
No. It requires the Tesseract OCR executable in addition to the Python wrapper. Text-based scanning works without OCR.

**Q10. What would be needed before real deployment?**  
Authentication, role-based access control, secure file handling and retention, privacy review, HTTPS, logging, rate limits, threat-intelligence validation and systematic accuracy evaluation.

## Demo day checklist
- Start the server and open the app before the presentation.
- Keep one benign and one suspicious test string ready.
- Never paste a real password, OTP, CVV or bank details into the demo.
- Create a sample incident and note the report ID.
- Change the status from Submitted to Under Review to Resolved.
- Explain that screenshot OCR is optional and that the prototype is not a production security service.


## Additional features in the updated build
- Admin login protects admin insights, scan history, and incident status updates. The local demo default is `ChangeMe-123!`; set `ADMIN_PASSWORD` to a private password before sharing.
- Automated checks run with `python -m pytest -q`.
- `evaluation_dataset.csv` and `python evaluate_dataset.py` demonstrate confusion matrix, accuracy, precision, and recall calculations. This tiny sample is only a classroom demonstration, not a trustworthy real-world benchmark.
- Authority/identity claims are flagged as warning clues only; no software in this prototype can verify the actual identity of a caller or sender from text alone.

- Optional experimental ML baseline: run `python train_model.py`; it uses TF-IDF and logistic regression on a small classroom dataset and adds a secondary label to scan results. Emphasize dataset limitations during the viva.


## Newly added features

- **Scan history:** Search previous scan previews by text, type, and risk level. Each row links to a PDF report.
- **PDF report:** Downloads a formatted report with scan metadata, risk score, findings, advice, and a limitation disclaimer.
- **Advanced URL analysis:** Checks look-alike hostname labels, punycode, IP hosts, `@`, URL encoding, shorteners, deep subdomains, and suspicious terms without opening the URL.
- **Cyber safety quiz:** Interactive questions show explanations and a final score.
- **Evaluation dashboard:** Reports accuracy, precision, recall, F1-score, and TP/TN/FP/FN for the rule-based threshold on the small included sample dataset. State clearly that these metrics are not real-world performance and do not evaluate the ML classifier.
- **Role-based admin:** `admin` can update incident status and view audit logs. `analyst` can read summaries and scan data but cannot perform admin-only actions. Credentials are configured through `.env`; sessions are local/in-memory and reset on restart.

## Demo credentials

For a fresh local demo, `.env.example` defaults to `admin` / `ChangeMe-123!` and `analyst` / `AnalystDemo-123!`. Change them before sharing.
