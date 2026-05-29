# Incident Response Playbooks

These playbooks detail the standard operating procedures (SOPs) for responding to alerts generated within the SOC simulation environment.

## 1. Brute Force Attempt
**Trigger:** 5 or more failed logins from a single IP within 5 minutes.
**Severity:** Medium
### Triage Steps
1. Verify if the targeted account is a standard user or an administrative account (e.g., Domain Admin).
2. Check if the login attempts originated from an internal or external IP address.
3. Review successful logins (Event ID 4624) for the targeted account immediately following the failed attempts.
### Escalation Path
- If a successful login is observed after the brute force attempt -> **Escalate to High (Account Compromise)**.
- If it is an internal employee who just forgot their password -> **Resolve as False Positive**.
### Containment Actions
- Temporarily lock out the affected user account.
- Block the source IP address at the perimeter firewall.
### RCA Notes
- Attacker used a dictionary attack from an external VPN node. Password policy needs to be enforced (MFA missing).

---

## 2. Suspicious PowerShell Execution
**Trigger:** PowerShell launched with `-EncodedCommand`, `Bypass`, or web download cmdlets.
**Severity:** High
### Triage Steps
1. Decode the Base64 command if applicable (e.g., using CyberChef).
2. Identify the parent process (e.g., `cmd.exe`, `winword.exe`).
3. Check for external network connections originating from the PowerShell process.
### Escalation Path
- If parent process is an Office application (e.g., Word Macro) -> **Escalate to Critical (Malware Infection)**.
- If executed by an IT administrator for legitimate script deployment -> **Resolve as False Positive**.
### Containment Actions
- Isolate the host from the network.
- Terminate the malicious PowerShell process tree.
### RCA Notes
- User opened a malicious document which spawned PowerShell to download a secondary payload.

---

## 3. Phishing Email Detection
**Trigger:** Email flagged with a high risk score by the Phishing Analyzer.
**Severity:** High
### Triage Steps
1. Extract IOCs: Sender domain, URLs, and attachment hashes.
2. Check firewall/proxy logs to see if any users clicked the URL.
3. Check EDR logs to see if the attachment was executed.
### Escalation Path
- If a user clicked the link and entered credentials -> **Escalate to Critical (Credential Theft)**.
- If the email was blocked by the gateway and not delivered -> **Resolve as True Positive (Contained)**.
### Containment Actions
- Delete the email from all user inboxes (e.g., using Office 365 Search and Purge).
- Reset credentials for any users who clicked the link.
- Block the sender domain and malicious URLs at the email gateway and proxy.
### RCA Notes
- External attacker spoofed an internal IT address to harvest credentials. Training required for affected users.
