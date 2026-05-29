import streamlit as st
import pandas as pd
import json
import os
from datetime import datetime

# Configure page
st.set_page_config(page_title="SOC Analyst Dashboard", layout="wide", page_icon="🛡️")

LOG_FILE = os.path.join(os.path.dirname(__file__), "..", "logs", "security_events.json")

# Add the analyzer path
import sys
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "analyzer"))
from phishing_parser import PhishingAnalyzer

@st.cache_data(ttl=5) # Refresh every 5 seconds
def load_data():
    if not os.path.exists(LOG_FILE):
        return pd.DataFrame()
    
    data = []
    with open(LOG_FILE, "r") as f:
        for line in f:
            try:
                data.append(json.loads(line))
            except:
                pass
    return pd.DataFrame(data)

def render_dashboard():
    st.title("🛡️ Enterprise Security Monitoring & Incident Response Lab")
    
    df = load_data()
    
    if df.empty:
        st.warning("No security logs found. Please run `python log_generator/generate_logs.py` to simulate traffic.")
        return

    # Metrics
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Events (24h)", len(df))
    with col2:
        failed_logins = len(df[df.get("EventID") == 4625]) if "EventID" in df.columns else 0
        st.metric("Failed Logins", failed_logins)
    with col3:
        malware_count = len(df[df.get("EventID") == 1116]) if "EventID" in df.columns else 0
        st.metric("Malware Detections", malware_count)
    with col4:
        powershell_count = len(df[df.get("EventID") == 4688]) if "EventID" in df.columns else 0
        st.metric("Suspicious Processes", powershell_count)

    st.markdown("---")

    # Tabs
    tab1, tab2, tab3, tab4 = st.tabs(["Alert Triage", "Threat Hunting", "Phishing Analyzer", "RCA Generator"])

    with tab1:
        st.header("🚨 Active Alerts")
        alerts_df = df[df.get("Status") == "Failed"] if "Status" in df.columns else pd.DataFrame()
        malware_df = df[df.get("EventID") == 1116] if "EventID" in df.columns else pd.DataFrame()
        powershell_df = df[df.get("EventID") == 4688] if "EventID" in df.columns else pd.DataFrame()
        
        combined_alerts = pd.concat([alerts_df, malware_df, powershell_df]).sort_values("Timestamp", ascending=False)
        st.dataframe(combined_alerts, use_container_width=True)

    with tab2:
        st.header("🔍 Threat Hunting Module")
        search_query = st.text_input("Search IOC (IP, Username, Hash, Event ID)")
        if search_query:
            # Convert everything to string for easy searching
            mask = df.astype(str).apply(lambda x: x.str.contains(search_query, case=False, na=False)).any(axis=1)
            results = df[mask]
            st.success(f"Found {len(results)} events matching '{search_query}'")
            st.dataframe(results, use_container_width=True)
            
            if len(results) > 0 and "SourceIP" in results.columns:
                st.subheader("Top Source IPs for this search")
                st.bar_chart(results["SourceIP"].value_counts())

    with tab3:
        st.header("🎣 Phishing Email Analyzer")
        st.write("Paste suspicious email metadata to analyze:")
        
        col_email_1, col_email_2 = st.columns(2)
        with col_email_1:
            sender = st.text_input("Sender Email", "admin@microsoft-support.xyz")
            subject = st.text_input("Subject", "URGENT: Password Reset")
            body = st.text_area("Email Body", "Your account will be suspended. Click here to verify.")
        with col_email_2:
            links = st.text_input("Links (comma separated)", "http://microsoft-support.xyz/login")
            attachments = st.text_input("Attachments (comma separated)", "invoice.zip, malware.exe")
            
        if st.button("Analyze Email"):
            analyzer = PhishingAnalyzer()
            email_data = {
                "sender": sender,
                "subject": subject,
                "body": body,
                "links": [l.strip() for l in links.split(",") if l.strip()],
                "attachments": [a.strip() for a in attachments.split(",") if a.strip()]
            }
            report = analyzer.analyze_email(email_data)
            
            st.subheader(f"Risk Score: {report['risk_score']}/100 ({report['severity']})")
            st.write("**Findings:**")
            for finding in report['findings']:
                st.error(finding)

    with tab4:
        st.header("📝 Incident RCA Generator")
        st.write("Generate a Root Cause Analysis report for a specific incident.")
        
        incident_type = st.selectbox("Incident Type", ["Brute Force Attack", "Malware Infection", "Phishing Campaign"])
        affected_user = st.text_input("Affected User/System")
        
        if st.button("Generate RCA"):
            st.markdown("### 📄 Root Cause Analysis Report")
            st.markdown(f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            st.markdown(f"**Incident Type:** {incident_type}")
            st.markdown(f"**Affected Entities:** {affected_user}")
            st.markdown("#### Summary")
            st.write(f"A {incident_type.lower()} was detected affecting {affected_user}. Security monitoring alerted on anomalous activity correlating with known attack patterns.")
            st.markdown("#### Containment & Eradication")
            st.write("- Isolate affected endpoint from the network.\n- Reset compromised user credentials.\n- Block malicious IPs/Domains at the firewall.")
            st.markdown("#### Recovery")
            st.write("- Run full antivirus scan on endpoint.\n- Restore affected files from backup if necessary.\n- Monitor for residual IOCs for 48 hours.")
            
if __name__ == "__main__":
    render_dashboard()
