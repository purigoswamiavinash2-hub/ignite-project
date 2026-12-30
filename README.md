# SKIT025 — ThreatGuard AI: AI-Based Phishing, Scam Message, Telegram Bot & Quishing Defense

![ThreatGuard AI Cover](./ThreatGuard_AI_Cover.png)

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render%20Cloud-be185d?style=for-the-badge)](https://threatguard-ai-rm2q.onrender.com)
[![API Docs](https://img.shields.io/badge/Swagger%20Docs-FastAPI-059669?style=for-the-badge)](https://threatguard-ai-rm2q.onrender.com/docs)
[![GitHub Repo](https://img.shields.io/badge/GitHub-ignite--project-181717?style=for-the-badge&logo=github)](https://github.com/purigoswamiavinash2-hub/ignite-project)

![ThreatGuard AI Shield](https://img.shields.io/badge/Security-AI%20Phishing%20Protection-be185d)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI%20%7C%20SQLite-green)
![Scikit-Learn](https://img.shields.io/badge/ML%20Engine-TF--IDF%20%2B%20Logistic%20Regression-blue)
![Chrome Extension](https://img.shields.io/badge/Extension-Manifest%20V3-orange)

## 🌐 Live Deployment Links
- **Live Web Dashboard:** https://threatguard-ai-rm2q.onrender.com
- **Interactive API Docs (Swagger):** https://threatguard-ai-rm2q.onrender.com/docs
- **Health Check:** https://threatguard-ai-rm2q.onrender.com/health
- **GitHub Repository:** https://github.com/purigoswamiavinash2-hub/ignite-project

> *Note: Hosted on Render's free tier — the first request after 15 minutes of inactivity may take 30–50 seconds to wake up.*

**ThreatGuard AI** is a complete, production-ready cybersecurity solution built for hackathons and real-world threat detection. It analyzes email, SMS, Telegram broadcasts, QR codes (Quishing), and URLs to detect phishing attempts, financial fraud, OTP/credential harvesting, and typosquatting/lookalike domains across **English, Hindi, and Hinglish**.

---

## 🚀 Key Features

1. **Zero-Downtime Dual-Engine Detection:**
   - **FastAPI ML Backend (Online):** TF-IDF text vectorizer + Logistic Regression classifier + heuristic rules + SQLite persistence.
   - **Edge AI Fail-Safe (Offline):** Seamless in-browser forensic fallback engine so live demos never crash or show an offline error screen.
   - **URL Structural Analyzer:** Detects raw IP hosts, suspicious TLDs (`.xyz`, `.top`), typosquatting/lookalikes, excessive subdomains, and URL shorteners.
2. **Executive Security Dashboard (Royal White & Velvet Rose SOC Theme):**
   - **Explainable AI (XAI) Message Scanner:** Token risk heatmap, radial threat gauge, MITRE ATT&CK tags, and live mobile mockup preview.
   - **Telegram Scam Bot & Broadcast Inspector:** Detects crypto airdrops, part-time task scams, fake giveaways, and generates copy-ready `@ThreatGuardScamBot` warning replies.
   - **Android SMS Companion & Telephony Shield:** Inbound SIM SMS simulator with TRAI header checks and automatic zero-trust OTP/PIN redaction.
   - **Quishing (QR Code) Scanner:** Decodes QR payloads locally via `jsQR` without ever opening suspicious URLs.
   - **1930 / CyberCrime.gov.in Complaint Draft Generator:** One-click formal cyber fraud complaint letter with integrity hash ready for India's National Cyber Crime Reporting Portal.
   - **Forensic Case History & Analytics:** Searchable/filterable scan history, downloadable reports, printable forensic certificates, and MITRE ATT&CK charts.
3. **Chrome Manifest V3 Extension:**
   - Monitors link clicks on web pages.
   - Displays real-time warning modals before navigation for HIGH and CRITICAL risk links.
   - Provides "Go Back (Safe)" and "Continue Anyway" override actions.
   - Includes quick manual URL scanner popup.

---

## 📁 Project Directory Structure

```
SKIT025-ThreatGuard/
├── backend/
│   ├── main.py                  # FastAPI REST API & Static file server
│   ├── config.py                # App configuration settings
│   ├── database.py              # SQLite & SQLAlchemy database setup
│   ├── models.py                # Database models for scan history
│   ├── schemas.py               # Pydantic request/response schemas
│   ├── ml_model.joblib          # Trained ML model binary
│   ├── train_model.py           # ML Model training & metric evaluation script
│   ├── requirements.txt         # Python dependencies
│   ├── services/
│   │   ├── detector.py          # Rule-based scam detection engine
│   │   ├── url_analyzer.py      # Structural URL & domain analysis
│   │   ├── ml_service.py        # ML text classification pipeline
│   │   └── aggregator.py        # Risk score aggregation engine
│   └── tests/
│       └── test_backend.py      # Pytest automated test suite
├── frontend/
│   ├── index.html               # Main dashboard web app layout
│   ├── style.css                # Dark navy CSS theme styling
│   └── app.js                   # Dashboard logic & API integration
├── extension/
│   ├── manifest.json            # Chrome Manifest V3 configuration
│   ├── popup.html               # Quick URL scanner popup UI
│   ├── popup.js                 # Extension popup script
│   ├── content.js               # Link click interceptor & alert modal
│   └── background.js            # Extension service worker
├── README.md                    # Project documentation
└── .env.example                 # Environment variable templates
```

---

## ⚡ Beginner Setup & Running Instructions

### Step 1: Open Terminal in Project Directory
Open your terminal (PowerShell or Command Prompt) and navigate to the folder:
```powershell
cd C:\Users\UCS\Documents\antigravity\mysterious-raman\SKIT025-ThreatGuard
```

### Step 2: Install Backend Dependencies
```powershell
pip install -r backend/requirements.txt
```

### Step 3: Start the ThreatGuard AI Application
Run the FastAPI backend server:
```powershell
python -m uvicorn backend.main:app --reload --port 8000
```

Once running:
- 🌐 **Web Dashboard:** Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) in your browser.
- 📚 **Swagger API Docs:** Open [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

---

## 🧩 Installing the Chrome Extension

1. Open Chrome and go to `chrome://extensions/`.
2. Enable **Developer mode** (toggle in the top-right corner).
3. Click **Load unpacked**.
4. Select the directory: `C:\Users\UCS\Documents\antigravity\mysterious-raman\SKIT025-ThreatGuard\extension`.
5. The **ThreatGuard AI Shield** icon will appear in your Chrome toolbar!

---

## 🧪 Running Automated Tests

To execute the automated backend pytest suite:
```powershell
python -m pytest backend/tests/test_backend.py
```

To re-train and evaluate the ML Model metrics:
```powershell
python backend/train_model.py
```

---

## 🏆 Hackathon Demonstration Script (3-Minute Presentation)

1. **Introduction:**
   *"Judges, phishing attacks account for 90% of data breaches today. Meet ThreatGuard AI—a multi-layered defense system that catches phishing before users fall victim."*
2. **Live Message Scanner Demo:**
   - Go to Message Scanner on the web dashboard.
   - Click "Sample Phishing SMS" and hit **Run AI Analysis**.
   - Show how ThreatGuard extracts URLs, calculates an 85/100 CRITICAL risk score, flags urgency language, and warns against entering OTPs.
3. **URL Structural Inspection Demo:**
   - Switch to URL Scanner, enter `http://paypa1-security-update.xyz/verify-login.php`.
   - Show typosquatting detection (`paypa1`), high-risk TLD (`.xyz`), and domain feature evidence.
4. **Chrome Extension Real-Time Intercept:**
   - Click any high-risk link in Chrome.
   - Show the full-screen warning modal intercepting the click with "Go Back" and "Continue Anyway".
5. **Analytics & History:**
   - Demonstrate the live trend charts, risk score distribution, and filterable case history.
