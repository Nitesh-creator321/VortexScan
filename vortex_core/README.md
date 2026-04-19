<div align="center">
  <h1>🛡️ VortexScan: Advanced Intelligence Security Suite</h1>
  <p>An enterprise-grade, Full-Stack Cross-Site Scripting (XSS) Vulnerability Assessment Framework</p>
  <p><strong>Developed & Maintained by <a href="https://github.com/Nitesh-creator321/VortexScan.git">Nitesh-creator321</a></strong></p>

  [![Version](https://img.shields.io/badge/Version-2.0-blue.svg)]()
  [![Python](https://img.shields.io/badge/Python-3.9+-yellow.svg)]()
  [![React](https://img.shields.io/badge/React-18+-cyan.svg)]()
  [![License](https://img.shields.io/badge/License-MIT-green.svg)]()
</div>

<br />

## 📖 Executive Summary & Essential Background

**VortexScan** is a scalable, extremely fast XSS vulnerability scanning engine with a decoupled architecture, exclusively built and owned by **Nitesh-creator321** ([Repository Link](https://github.com/Nitesh-creator321/VortexScan.git)). Born from the need to move beyond simple terminal-based penetration tools, VortexScan features highly advanced fuzzing capabilities and a powerful logic engine, all encapsulated behind a premium, beautiful custom **React.js web interface** and a **Flask REST API**.

Traditional XSS scanners only shoot generic payloads and hope they execute. VortexScan operates differently:
1. It crawls the target and parses the DOM.
2. It analyzes the specific context of where user input reflects (within HTML tags, inside JavaScript strings, inside script blocks, etc.).
3. It intelligently engineers precise payloads designed to break out of that specific context to execute JavaScript.
4. It features a complete Web Application Firewall (WAF) detector that automatically modulates the outgoing payloads if security appliances (like Cloudflare, AWS WAF, or ModSecurity) are detected.

---

## 🔥 Key Features

- **Modern Web Dashboard:** A stunning, premium "Icy Light" React interface utilizing Glassmorphism, CSS variables, and fluid responsive design for security auditing.
- **Asynchronous DOM Tracing:** Emulates browser environments to trace dangerous variables injected deep inside hidden forms and input parameters.
- **Persistent Intelligence Database:** Every scan is permanently cataloged in an embedded SQLite3 database (`audit_history.db`) for long-term historical tracking of targets and discovered vulnerabilities.
- **Customizable Engine Profiles:** Security auditors can dynamically configure Request Timeouts, Network Delays (to beat WAF rate-limiting), and inject custom User-Agents or Cookies directly from the UI.
- **Reporting Generator:** 1-click generation of fully formatted `.txt` threat intelligence reports outlining the exact trace of the execution and payload used to breach the target.

---

## 🏗️ Technical Architecture & Project Structure

The project has been refactored into two distinct microservices communicating over standard HTTP/CORS:

### Directory Layout

```text
VortexScan/
│
├── frontend/                     # React User Interface
│   ├── src/
│   │   ├── App.jsx               # Main Dashboard Logic & Polling mechanisms
│   │   ├── index.css             # Premium Styling System (Variables, Animations)
│   │   └── main.jsx              # React DOM Entrypoint
│   └── package.json              # Node Dependencies (Vite, Axios, Lucide-React)
│
└── vortex_core/                  # Python Intelligence Engine
    ├── api.py                    # Flask API Gateway (Endpoints: /scan, /stats, /history)
    ├── db_manager.py             # SQLite3 Abstraction Layer
    ├── xsstrike.py               # The core Fuzzing & Execution Engine
    ├── core/                     # Payload generation, WAF Detection, and DOM traversing modules
    ├── audit_history.db          # Auto-generated historical ledger
    └── requirements.txt          # Python Dependencies
```

---

## 🚀 Installation & Deployment Guide

You must run both the Python backend and the Node.js frontend simultaneously.

### Step 1: Initialize the Python Command Core
Open your terminal and step into the `vortex_core` directory.

```bash
# Enter the backend directory
cd vortex_core

# Set up the isolated Python Environment (Recommended)
python -m venv venv
venv\Scripts\activate      # Windows Command
source venv/bin/activate   # Linux/macOS Command

# Install required penetration testing packages
pip install -r requirements.txt
pip install flask flask-cors fuzzywuzzy tld requests

# Start the Flask API on Port 5000
python api.py
```
*You should see output indicating your API is running on `127.0.0.1:5000`.*

### Step 2: Initialize the React Frontend Dashboard
Open a **new, separate terminal window** so both services run at the same time.

```bash
# Enter the frontend application directory
cd frontend

# Install the Node module packages
npm install

# Start the high-speed Vite server
npm run dev
```
*The terminal will output a localhost link (typically `http://localhost:5173`). Ctrl+Click it to open your new dashboard!*

---

## 💻 How to Conduct an Audit (Usage)

1. **Dashboard Overview:** Open your browser to the local Vite port. You will be greeted by the Dashboard, showing total lifetime scans and vulnerability detections.
2. **Scanner Execution:**
   - Enter your target URL into the input field (Example: `http://testphp.vulnweb.com/search.php?test=query`).
   - *Note: XSS scanners require a vulnerable parameter (like `?id=` or `?search=`) to fuzz.*
3. **Advanced Tweak (Settings Tab):** 
   - If the external site is slow, increase the **Timeout** parameter to `15` seconds.
   - If the external site is blocking you, add a **Delay** parameter (`1.0` seconds) to fly under the WAF's radar.
4. **Analysis:** Click **Execute**. The python backend will securely execute the heuristics engine and instantly stream the interactive console output back to the React UI. Successful breakouts will trigger a **🔴 VULNERABLE** flag.

<br />

> **⚠️ Disclaimer & Legal Notice:** 
> VortexScan is an offensive security tool built exclusively for authorized auditing, penetration testing, and educational cyber defense research. It is illegal to scan, fuzz, or compromise targets for which you do not have explicit, documented permission. The developers assume absolutely no liability for misuse, damage, or legal repercussions resulting from the deployment of this software. Always audit responsibly.