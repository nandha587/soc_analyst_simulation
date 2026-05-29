# 🛡️ Enterprise Security Monitoring & Incident Response Lab (SOC Simulation)

An interactive, high-fidelity Security Operations Center (SOC) simulation environment designed for threat hunting, security monitoring, and incident response training. This project simulates an enterprise network generating security events, detects threat patterns using a mock SIEM dashboard, analyzes phishing attempts, and generates comprehensive Root Cause Analysis (RCA) reports.

---

## 🚀 Features

- **High-Fidelity Log Generator**: Simulates realistic Windows Security Event logs (Event IDs 4624, 4625, 4688, 1116) including brute force attacks, obfuscated PowerShell executions, malware detections, and normal traffic using synthetic identities.
- **Interactive SOC Dashboard**: A Streamlit-based interface that functions as a lightweight SIEM console, offering:
  - **Alert Triage**: Real-time correlation and visualization of security events.
  - **Threat Hunting**: Dynamic queries across all event data with visual analytics.
  - **Phishing Analyzer**: Extract and score IOCs (sender, body, links, attachments) to calculate threat severity.
  - **Incident RCA Generator**: Semi-automated playbook-driven Root Cause Analysis report builder.
- **Incident Response Playbooks**: Hardened Standard Operating Procedures (SOPs) detailing triage steps, containment actions, and escalation paths for major alert classes.
- **Microsoft Sentinel KQL Rules**: Production-ready Kusto Query Language queries to deploy detections for all simulated threats in live environments.

---

## 📂 Repository Structure

```directory
soc_analyst_simulation/
├── analyzer/
│   └── phishing_parser.py       # Phishing email IOC analyzer & scoring engine
├── dashboard/
│   └── app.py                  # Streamlit-based SIEM analyst dashboard
├── log_generator/
│   └── generate_logs.py        # Background threat & event log generator
├── playbooks/
│   └── incident_playbooks.md   # SOPs and incident response workflows
├── siem_rules/
│   └── sentinel_kql_queries.md # Production KQL rules for Microsoft Sentinel
├── .gitignore                  # Prevents committing local logs and bytecode
├── requirements.txt            # Python dependencies
└── start.bat                   # Automation script to start the entire lab
```

---

## 🛠️ Setup & Installation

### Prerequisites

- Python 3.8 or higher installed on your system.

### Steps

1. **Clone the Repository**:
   ```bash
   git clone https://github.com/nandha587/soc_analyst_simulation.git
   cd soc_analyst_simulation
   ```

2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Launch the Lab**:
   Run the automation script to start the log generator and Streamlit dashboard simultaneously:
   ```bash
   .\start.bat
   ```
   *If you are in a PowerShell environment that restricts script execution, run:*
   ```powershell
   cmd /c start.bat
   ```

---

## 🔍 How to Use the Lab

### Phase 1: Security Monitoring & Log Generation
Once launched, the log generator runs in the background and writes real-time security events into `logs/security_events.json`. 

### Phase 2: SIEM Threat Hunting & Triage
Open the Streamlit Dashboard (by default, `http://localhost:8501`) and explore the modules:
1. **Alert Triage**: Investigate failed logins and active alerts. Look for repeated failures indicating a dictionary attack.
2. **Threat Hunting**: Use the search bar to pivot on specific indicators (e.g., suspicious IPs or PowerShell command-line arguments like `-EncodedCommand`).
3. **Phishing Analyzer**: Paste suspicious email metadata (e.g., sender: `admin@microsoft-support.xyz`, link: `http://microsoft-support.xyz/login`) to evaluate severity.
4. **RCA Generator**: Document your findings and produce professional reports outlining containment and recovery steps based on the included **Incident Response Playbooks**.

---

## 🛡️ Detections Simulates (KQL Mapping)

The laboratory simulates the following scenarios, mapped directly to Microsoft Sentinel rules:
- **Brute Force Detection**: Event ID 4625 (5+ failures in 5 min from same IP).
- **Suspicious PowerShell Execution**: Event ID 4688 (Process creation checking for `-ExecutionPolicy Bypass`, `Net.WebClient`, etc.).
- **Antimalware Threat Action**: Event ID 1116 (Defender quarantine and containment).

*Refer to [sentinel_kql_queries.md](siem_rules/sentinel_kql_queries.md) for full query scripts.*

---

## 📜 License

This project is licensed under the MIT License - see the LICENSE file for details.
