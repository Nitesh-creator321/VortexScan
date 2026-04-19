<div align="center">
  <h1>🛡️ VortexScan Security Suite</h1>
  <p>An Advanced, Intelligent Full-Stack Cross-Site Scripting (XSS) Vulnerability Assessment Engine</p>
  <br />
  <p><strong>Developed & Maintained by <a href="https://github.com/Nitesh-creator321/VortexScan.git">Nitesh-creator321</a></strong></p>
</div>

<br />

## 📖 Essential Background & Project Overview
**VortexScan** is a custom full-stack security project conceived, designed, and entirely developed by **Nitesh-creator321** ([Repository Link](https://github.com/Nitesh-creator321/VortexScan.git)). It was born out of the necessity to bring enterprise-grade vulnerability scanning capabilities into a premium, modern, and accessible user interface. With highly advanced custom parsing and fuzzing logic built from the ground up, VortexScan takes heuristic XSS detection to the next level by operating seamlessly within a scalable dual-architecture system completely engineered by Nitesh.

Instead of relying purely on a command-line interface, VortexScan features a bespoke **React.js Frontend Dashboard** communicating asynchronously via a custom **Python RestFUL API**. This decoupling allows security auditors and penetration testers to configure engine parameters, monitor real-time fuzzing outputs, and export PDF/Text intelligence reports straight from a high-end web GUI. 

The core engine is not a simple payload spitter; it features:
- **Intelligent Payload Generation:** Dynamically crafts context-aware JavaScript payloads depending on the DOM reflection.
- **WAF Evasion Capabilities:** Implements deep evasion logic to bypass standard Web Application Firewalls.
- **Asynchronous Spidering & DOM XSS Checking:** Crawls the target for hidden input vectors and hidden parameters before executing fuzzing strings.

---

## 🏗️ Architecture Stack

VortexScan operates on a decoupled Full-Stack layout:

1. **The Intelligence Frontend (`/frontend`)**
   * **Framework:** React.js powered by Vite for lightning-fast HMR.
   * **Styling:** Custom "Premium Light" aesthetic crafted from scratch using raw CSS variables, glassmorphism, and responsive flexboxes.
   * **Interactivity:** Real-time polling via Axios to fetch log statuses, engine output, and historical scan statistics.

2. **The Command Core (`/vortex_core`)**
   * **API Gateway:** A Flask-based RESTful API (`api.py`) exposing endpoints to trigger scans, fetch histories, and compute system metrics.
   * **Security Engine:** The heavily modified heuristics scanner (`xsstrike.py` and `core/`) responsible for fuzzing and analyzing GET/POST responses.
   * **Persistence:** SQLite3 database (`db_manager.py`) tracking all recorded targets, vulnerability statuses, timestamps, and full execution tracebacks.

---

## 🚀 Installation & Setup

### Prerequisites
Make sure you have **Node.js** (v18+) and **Python** (3.9+) installed on your machine.

### 1. Initialize the Python Backend API
Start by navigating into the root directory and preparing your Python virtual environment.
```bash
# Move into the core framework folder
cd vortex_core

# (Optional but Recommended) Create & activate a virtual environment
python -m venv venv
venv\Scripts\activate   # [Windows]
# source venv/bin/activate  # [Linux/Mac]

# Install all engine and API requirements
pip install -r requirements.txt
pip install flask flask-cors fuzzywuzzy tld requests

# Boot up the API Gateway
python api.py
```
*The backend API will proudly serve on `http://127.0.0.1:5000`.*

### 2. Bootstrapping the React Dashboard
Open a **new terminal tab** and leave the Python backend running in the background.

```bash
# Move into the frontend application directory
cd frontend

# Install Node dependencies
npm install

# Start the Vite development framework
npm run dev
```
*Your React interface is now running blazing fast on `http://localhost:5173`. Open this link in your browser!*

---

## 💻 Usage Instructions

1. **Target Selection:** Navigate to the "Scanner" tab and input your target URL (e.g. `http://demo.testfire.net/search.aspx?txtSearch=admin`). 
2. **Scanner Tuning:** Click the "Settings" tab to modify timeouts, adjust thread delays (to avoid WAF bans), inject custom `User-Agent` headers, or disable DOM tracing.
3. **Execution:** Hit the Execute button. The Python engine will spin up, crawl the URL, inject its payload mutations, and stream the console trace straight back to your dashboard in real-time.
4. **Historical Audits:** Every scan is permanently saved. Visit the "History" tab to review previously assessed targets and determine if they were marked as "Secure" or "🔴 Vulnerable".

<br />

> **Disclaimer:** *This tool was developed strictly for educational purposes and authorized auditing on systems you explicitly own or have legal permission to test. Do not use VortexScan against any foreign web applications without authorization.*
