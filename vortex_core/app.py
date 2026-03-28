import streamlit as st
import subprocess
import sys
import re
import requests
import os
import db_manager
import pandas as pd

# Custom Page Branding
st.set_page_config(page_title="VortexScan | Advanced XSS Suite", layout="wide", page_icon="🛡️")

# Custom CSS for modern look
st.markdown("""
<style>
    div[data-testid="metric-container"] {
        background-color: #1e1e2f;
        border-radius: 5px;
        padding: 10px;
        border: 1px solid #333;
    }
</style>
""", unsafe_allow_html=True)

# Sidebar for Author Attribution
with st.sidebar:
    st.title("🛡️ VortexScan v2.0")
    st.markdown("---")
    st.markdown("**Developed by:** Nitesh")
    st.markdown("**Core Engine:** Vortex Core (v3.1.5)")
    st.info("A comprehensive suite for detecting Cross-Site Scripting vulnerabilities.")
    
    # Global metrics
    total_scans, vulnerable_scans = db_manager.get_scan_stats()
    st.metric(label="Total Scans", value=total_scans)
    st.metric(label="Vulnerabilities Detected", value=vulnerable_scans)

# --- TABS SETUP ---
tab_scanner, tab_history, tab_settings = st.tabs(["🚀 Scanner", "📜 History", "⚙️ Settings"])

# ==========================================
# SETTINGS TAB
# ==========================================
with tab_settings:
    st.header("⚙️ Core Engine Configuration")
    st.markdown("Customize how the Vortex Core engine behaves during an audit.")
    
    col_s1, col_s2 = st.columns(2)
    with col_s1:
        req_timeout = st.slider("Request Timeout (seconds)", min_value=1, max_value=20, value=5, help="Time to wait for server response")
        req_delay = st.slider("Delay Between Requests (seconds)", min_value=0.0, max_value=5.0, value=0.0, step=0.1, help="Throttle requests to avoid WAF blocks")
    
    with col_s2:
        skip_dom = st.checkbox("Skip DOM XSS Testing", value=True, help="Disable headless browser DOM analysis to speed up tests")
        skip_prompt = st.checkbox("Skip Engine Prompts", value=True, help="Always run non-interactively")
        
    st.subheader("Custom HTTP Headers")
    custom_headers = st.text_area("Additional Headers", placeholder="Cookie: session=12345\nUser-Agent: CustomAgent/1.0", help="One header per line (e.g., Key: Value)")

# ==========================================
# SCANNER TAB
# ==========================================
with tab_scanner:
    st.title("🛡️ VortexScan Security Dashboard")
    st.markdown("Enter a target URL below to perform an automated XSS vulnerability assessment.")

    col1, col2 = st.columns([3, 1])
    with col1:
        url = st.text_input("🔗 Target URL", placeholder="http://example.com/page.php?id=1", label_visibility="collapsed")
    with col2:
        start_btn = st.button("🚀 Execute Security Audit", use_container_width=True)

    if start_btn:
        if url:
            st.info("🔍 Phase 1: Verifying target connectivity...")
            
            try:
                headers = {"User-Agent": "VortexScan-Security-Agent/2.0"}
                if custom_headers:
                    for line in custom_headers.split('\\n'):
                        if ':' in line:
                            k, v = line.split(':', 1)
                            headers[k.strip()] = v.strip()

                check = requests.get(url, timeout=20, headers=headers, verify=False)
                is_up = True
            except Exception:
                is_up = False
            
            if not is_up:
                st.error("❌ Target Unreachable. Audit aborted.")
                db_manager.add_scan(target_url=url, status="Unreachable", raw_output="Target did not respond.")
            else:
                st.success("✅ Connectivity established. Launching Vortex Core...")
                
                engine_path = os.path.join("main.py")
                
                if not os.path.exists(engine_path):
                    st.error(f"❌ System Error: Could not find engine at {engine_path}.")
                else:
                    with st.spinner("🚀 Audit in progress... Analyzing HTML contexts and generating payloads."):
                        try:
                            # Build command dynamically based on settings
                            cmd = [
                                sys.executable,
                                engine_path,
                                "-u", url,
                                "--timeout", str(req_timeout),
                                "--delay", str(req_delay)
                            ]
                            
                            if skip_dom:
                                cmd.append("--skip-dom")
                            if skip_prompt:
                                cmd.append("--skip")

                            if custom_headers:
                                for line in custom_headers.split('\\n'):
                                    if ':' in line:
                                        cmd.append("--headers")
                                        cmd.append(line.strip())

                            result = subprocess.run(
                                cmd,
                                capture_output=True,
                                text=True,
                                encoding='utf-8',
                                errors='ignore',
                                timeout=300
                            )

                            full_output = result.stdout + result.stderr
                            clean_output = re.sub(r'\x1b\\[[0-9;]*m', '', full_output)
                            
                            st.subheader("Audit Results")
                            
                            status_str = "Completed"
                            if "vulnerable" in clean_output.lower() or "[++]" in clean_output:
                                st.error("🔴 VULNERABILITY DETECTED: Target is susceptible to XSS attacks.")
                                status_str = "🔴 VULNERABLE"
                                st.toast("Vulnerability found!", icon="🔴")
                            elif "no parameters to test" in clean_output.lower():
                                st.warning("⚪ INCONCLUSIVE: No URL parameters found for testing.")
                                status_str = "⚪ Inconclusive"
                            elif "can't open file" in clean_output or "No such file" in clean_output:
                                st.error("❌ Path Error: Engine file could not be opened.")
                                status_str = "Error"
                            else:
                                st.success("🟢 SECURE: No XSS vulnerabilities found during this audit.")
                                status_str = "🟢 Secure"
                                st.balloons()
                                st.toast("Scan finished safely", icon="🟢")

                            # Log to DB
                            db_manager.add_scan(target_url=url, status=status_str, raw_output=clean_output)

                            with st.expander("📄 View Full Technical Intelligence Report"):
                                st.code(clean_output, language="text")

                            # Report Download functionality
                            report_content = f"VortexScan Intelligence Report\\n"
                            report_content += f"Target: {url}\\n"
                            report_content += f"Status: {status_str}\\n"
                            report_content += "="*40 + "\\n"
                            report_content += clean_output
                            
                            st.session_state['last_report'] = report_content

                        except subprocess.TimeoutExpired:
                            st.error("⏱️ Audit Timeout: The target took too long to respond.")
                            db_manager.add_scan(target_url=url, status="⏱️ Timeout", raw_output="")
                        except Exception as e:
                            st.error(f"❌ Execution Error: {e}")
                            db_manager.add_scan(target_url=url, status="Error", raw_output=str(e))
        else:
            st.warning("⚠️ Action required: Please provide a target URL.")

    # Render Download Button outside the start_btn flow so it actually functions
    if 'last_report' in st.session_state:
        st.download_button(
            label="📥 Download Security Report (.txt)",
            data=st.session_state['last_report'],
            file_name=f"vortexscan_report.txt",
            mime="text/plain",
            use_container_width=True
        )

# ==========================================
# HISTORY TAB
# ==========================================
with tab_history:
    st.header("📜 Audit History")
    st.markdown("Chronological record of all executed security audits.")
    
    if st.button("🔄 Refresh Data"):
        st.rerun()

    scans = db_manager.get_all_scans()
    
    if len(scans) > 0:
        df = pd.DataFrame(scans)
        # Drop raw output from main view to save space
        df_view = df.drop(columns=["Output"]) 
        st.dataframe(df_view, use_container_width=True)
        
        st.markdown("### View Details")
        selected_id = st.selectbox("Select Scan ID to view raw output", df['ID'].tolist())
        if selected_id:
            scan_detail = next(item for item in scans if item["ID"] == selected_id)
            st.code(scan_detail["Output"], language="text")
    else:
        st.info("No scans have been performed yet.")