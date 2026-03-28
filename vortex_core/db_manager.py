import sqlite3
import os
from datetime import datetime

# Get the directory of the current script
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'audit_history.db')

def get_connection():
    return sqlite3.connect(DB_PATH)

def init_db():
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            status TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            raw_output TEXT
        )
    ''')
    conn.commit()
    conn.close()

def add_scan(target_url, status, raw_output=""):
    conn = get_connection()
    c = conn.cursor()
    scan_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute('''
        INSERT INTO scans (target_url, status, scan_date, raw_output)
        VALUES (?, ?, ?, ?)
    ''', (target_url, status, scan_date, raw_output))
    conn.commit()
    conn.close()

def get_all_scans():
    conn = get_connection()
    c = conn.cursor()
    c.execute('SELECT id, target_url, status, scan_date, raw_output FROM scans ORDER BY id DESC')
    rows = c.fetchall()
    conn.close()
    
    # Return as list of dictionaries
    scans = []
    for row in rows:
        scans.append({
            "ID": row[0],
            "Target URL": row[1],
            "Status": row[2],
            "Date": row[3],
            "Output": row[4]
        })
    return scans

def get_scan_stats():
    conn = get_connection()
    c = conn.cursor()
    
    c.execute('SELECT COUNT(*) FROM scans')
    total_scans = c.fetchone()[0]
    
    c.execute('SELECT COUNT(*) FROM scans WHERE status="Vulnerable" OR status="🔴 VULNERABILITY DETECTED"')
    vulnerable_scans = c.fetchone()[0]
    
    conn.close()
    
    return total_scans, vulnerable_scans

# Initialize on import
init_db()
