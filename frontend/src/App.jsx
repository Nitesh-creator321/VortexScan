import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { Shield, Settings, History, Lock, Unlock, Play, Download } from 'lucide-react';
import './index.css';

const API_BASE = 'http://127.0.0.1:5000/api';

function App() {
  const [activeTab, setActiveTab] = useState('scanner');
  const [stats, setStats] = useState({ total_scans: 0, vulnerable_scans: 0 });

  useEffect(() => {
    fetchStats();
  }, [activeTab]);

  const fetchStats = async () => {
    try {
      const res = await axios.get(`${API_BASE}/stats`);
      setStats(res.data);
    } catch (e) {
      console.error("Could not fetch stats");
    }
  };

  return (
    <div className="app-container">
      <div className="sidebar">
        <h1>🛡️ VortexScan</h1>
        <p style={{ color: 'var(--text-secondary)', marginBottom: '2rem' }}>v2.0 Advanced Engine</p>
        
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          <button 
            className={`tab ${activeTab === 'scanner' ? 'active' : ''}`}
            onClick={() => setActiveTab('scanner')}
            style={{ textAlign: 'left', padding: '1rem', background: 'transparent' }}
          >
            <Shield size={18} /> Scanner
          </button>
          <button 
            className={`tab ${activeTab === 'settings' ? 'active' : ''}`}
            onClick={() => setActiveTab('settings')}
            style={{ textAlign: 'left', padding: '1rem', background: 'transparent' }}
          >
            <Settings size={18} /> Settings
          </button>
          <button 
            className={`tab ${activeTab === 'history' ? 'active' : ''}`}
            onClick={() => setActiveTab('history')}
            style={{ textAlign: 'left', padding: '1rem', background: 'transparent' }}
          >
            <History size={18} /> History
          </button>
        </div>

        <div className="metrics-container">
          <div className="metric-card">
            <div style={{color: 'var(--text-secondary)', fontSize: '0.875rem'}}>Total Audits</div>
            <div className="metric-value">{stats.total_scans}</div>
          </div>
          <div className="metric-card" style={{borderColor: 'rgba(255,0,60,0.3)'}}>
            <div style={{color: 'var(--text-secondary)', fontSize: '0.875rem'}}>Vulnerabilities</div>
            <div className="metric-value" style={{color: 'var(--danger)'}}>{stats.vulnerable_scans}</div>
          </div>
        </div>
      </div>

      <div className="main-content">
        {activeTab === 'scanner' && <ScannerPanel />}
        {activeTab === 'settings' && <SettingsPanel />}
        {activeTab === 'history' && <HistoryPanel />}
      </div>
    </div>
  );
}

// =======================
// SCANNER PANEL
// =======================
function ScannerPanel() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);

  const startScan = async () => {
    if (!url) return;
    setLoading(true);
    setResult(null);

    try {
      // Get settings from localStorage
      const timeout = localStorage.getItem('vs_timeout') || 5;
      const delay = localStorage.getItem('vs_delay') || 0;
      const skipDom = localStorage.getItem('vs_skipdom') !== 'false';
      const headers = localStorage.getItem('vs_headers') || '';

      const res = await axios.post(`${API_BASE}/scan`, {
        url,
        timeout: parseInt(timeout),
        delay: parseFloat(delay),
        skip_dom: skipDom,
        headers: headers
      });
      setResult(res.data);
    } catch (e) {
      setResult({
        status: "Error",
        output: e.response?.data?.error || e.message
      });
    } finally {
      setLoading(false);
    }
  };

  const handleDownload = () => {
    if (!result) return;
    const content = `VortexScan Intelligence Report\nTarget: ${url}\nStatus: ${result.status}\n========================================\n${result.output}`;
    const element = document.createElement("a");
    const file = new Blob([content], {type: 'text/plain'});
    element.href = URL.createObjectURL(file);
    element.download = "vortexscan_report.txt";
    document.body.appendChild(element);
    element.click();
  };

  return (
    <div className="panel">
      <h2>Security Audit Dashboard</h2>
      <p style={{color: 'var(--text-secondary)', marginBottom: '2rem'}}>Enter a target URL to initiate an automated XSS vulnerability assessment.</p>
      
      <div className="input-group">
        <input 
          type="text" 
          placeholder="http://example.com/page.php?id=1" 
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        <button onClick={startScan} disabled={loading || !url}>
          {loading ? <div className="spinner"></div> : <Play size={18} />} 
          {loading ? 'Auditing...' : 'Execute'}
        </button>
      </div>

      {result && (
        <div style={{marginTop: '2rem'}}>
          <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem'}}>
            <h3>Audit Results</h3>
            {result.status.includes('VULNERABLE') ? 
                <span className="status-badge status-vulnerable"><Unlock size={14} style={{display:'inline', verticalAlign:'middle'}}/> Vulnerable</span> : 
             result.status.includes('Secure') ? 
                <span className="status-badge status-secure"><Shield size={14} style={{display:'inline', verticalAlign:'middle'}}/> Secure</span> : 
                <span className="status-badge status-pending">{result.status}</span>
            }
          </div>
          <div className="terminal">
            {result.output}
          </div>
          <button onClick={handleDownload} style={{marginTop: '1rem', width: '100%', background: 'transparent', border: '1px solid var(--accent-primary)', color: 'var(--accent-primary)'}}>
            <Download size={18} /> Download Full Intelligence Report
          </button>
        </div>
      )}
    </div>
  );
}

// =======================
// SETTINGS PANEL
// =======================
function SettingsPanel() {
  const [timeout, setTimeoutVal] = useState(localStorage.getItem('vs_timeout') || '5');
  const [delay, setDelay] = useState(localStorage.getItem('vs_delay') || '0');
  const [skipDom, setSkipDom] = useState(localStorage.getItem('vs_skipdom') !== 'false');
  const [headers, setHeaders] = useState(localStorage.getItem('vs_headers') || '');

  const saveSettings = () => {
    localStorage.setItem('vs_timeout', timeout);
    localStorage.setItem('vs_delay', delay);
    localStorage.setItem('vs_skipdom', skipDom);
    localStorage.setItem('vs_headers', headers);
    alert('Settings saved successfully!');
  };

  return (
    <div className="panel">
      <h2>Engine Configuration</h2>
      <p style={{color: 'var(--text-secondary)', marginBottom: '2rem'}}>Tune the VortexScan fuzzing parameters.</p>
      
      <div style={{display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '2rem'}}>
        <div>
          <label style={{display: 'block', marginBottom: '0.5rem'}}>Request Timeout (sec)</label>
          <input type="number" value={timeout} onChange={(e)=>setTimeoutVal(e.target.value)} />
        </div>
        <div>
          <label style={{display: 'block', marginBottom: '0.5rem'}}>Delay Between Requests (sec)</label>
          <input type="number" step="0.1" value={delay} onChange={(e)=>setDelay(e.target.value)} />
        </div>
      </div>
      
      <div style={{marginTop: '1.5rem'}}>
        <label style={{display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer'}}>
          <input type="checkbox" checked={skipDom} onChange={(e)=>setSkipDom(e.target.checked)} style={{width: 'auto'}}/>
          Skip DOM XSS Testing (Faster)
        </label>
      </div>

      <div style={{marginTop: '2rem'}}>
        <label style={{display: 'block', marginBottom: '0.5rem'}}>Custom HTTP Headers (One per line)</label>
        <textarea 
          rows={5} 
          placeholder="Cookie: session=123&#10;User-Agent: SecureBot" 
          value={headers}
          onChange={(e)=>setHeaders(e.target.value)}
        />
      </div>

      <button onClick={saveSettings} style={{marginTop: '2rem'}}>Save Configurations</button>
    </div>
  );
}

// =======================
// HISTORY PANEL
// =======================
function HistoryPanel() {
  const [scans, setScans] = useState([]);

  useEffect(() => {
    fetchHistory();
  }, []);

  const fetchHistory = async () => {
    try {
      const res = await axios.get(`${API_BASE}/history`);
      setScans(res.data.scans);
    } catch (e) {
      console.error(e);
    }
  };

  return (
    <div className="panel">
      <h2>Audit History</h2>
      <p style={{color: 'var(--text-secondary)', marginBottom: '2rem'}}>Chronological record of all executions.</p>
      
      <div style={{overflowX: 'auto'}}>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Date</th>
              <th>Target URL</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {scans.map(s => (
              <tr key={s.ID}>
                <td>#{s.ID}</td>
                <td style={{color: 'var(--text-secondary)'}}>{s.Date}</td>
                <td>{s["Target URL"]}</td>
                <td>
                  <span className={`status-badge ${s.Status.includes('VULNERABLE') ? 'status-vulnerable' : s.Status.includes('Secure') ? 'status-secure' : 'status-pending'}`}>
                    {s.Status}
                  </span>
                </td>
              </tr>
            ))}
            {scans.length === 0 && (
              <tr><td colSpan="4" style={{textAlign: 'center', color: 'var(--text-secondary)'}}>No scans recorded yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default App;
