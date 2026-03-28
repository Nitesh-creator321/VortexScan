from flask import Flask, request, jsonify
from flask_cors import CORS
import subprocess
import sys
import re
import os
import db_manager

app = Flask(__name__)
CORS(app)  # Enable CORS for the frontend to communicate

@app.route('/api/stats', methods=['GET'])
def get_stats():
    total_scans, vulnerable_scans = db_manager.get_scan_stats()
    return jsonify({
        "total_scans": total_scans,
        "vulnerable_scans": vulnerable_scans
    })

@app.route('/vulnerable', methods=['GET'])
def vulnerable_page():
    # Intentionally vulnerable XSS endpoint for guaranteed local testing
    search_query = request.args.get('search', 'guest')
    return f"<h1>Search Results</h1><p>You searched for: {search_query}</p>"

@app.route('/api/history', methods=['GET'])
def get_history():
    scans = db_manager.get_all_scans()
    return jsonify({"scans": scans})

@app.route('/api/scan', methods=['POST'])
def start_scan():
    data = request.json
    if not data or 'url' not in data:
        return jsonify({"error": "Missing 'url' parameter"}), 400

    url = data['url']
    timeout = str(data.get('timeout', 5))
    delay = str(data.get('delay', 0.0))
    skip_dom = data.get('skip_dom', True)
    custom_headers = data.get('headers', "")

    engine_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "xsstrike.py")
    
    if not os.path.exists(engine_path):
        return jsonify({"error": f"Engine not found at {engine_path}"}), 500

    cmd = [
        sys.executable,
        engine_path,
        "-u", url,
        "--timeout", timeout,
        "--delay", delay
    ]
    
    if skip_dom:
        cmd.append("--skip-dom")
    cmd.append("--skip") # Always non-interactive

    if custom_headers:
        for line in custom_headers.split('\n'):
            if ':' in line:
                cmd.append("--headers")
                cmd.append(line.strip())

    try:
        # Run subprocess (synchronous for simplicity; production should use Celery or Async)
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='ignore',
            timeout=300
        )

        full_output = result.stdout + result.stderr
        clean_output = re.sub(r'\x1b\[[0-9;]*m', '', full_output)
        
        status_str = "Completed"
        if "vulnerable" in clean_output.lower() or "[++]" in clean_output or "payload:" in clean_output.lower() or "[+]" in clean_output:
            status_str = "🔴 VULNERABLE"
        elif "no parameters to test" in clean_output.lower():
            status_str = "⚪ Inconclusive"
        elif "can't open file" in clean_output or "No such file" in clean_output:
            status_str = "Error"
        else:
            status_str = "🟢 Secure"

        # Log to Database
        db_manager.add_scan(target_url=url, status=status_str, raw_output=clean_output)

        return jsonify({
            "status": status_str,
            "output": clean_output,
            "url": url
        })

    except subprocess.TimeoutExpired:
        status_str = "⏱️ Timeout"
        db_manager.add_scan(target_url=url, status=status_str, raw_output="")
        return jsonify({"error": "Scan timed out", "status": status_str}), 504
    except Exception as e:
        db_manager.add_scan(target_url=url, status="Error", raw_output=str(e))
        return jsonify({"error": str(e), "status": "Error"}), 500

if __name__ == '__main__':
    app.run(port=5000, debug=True)
