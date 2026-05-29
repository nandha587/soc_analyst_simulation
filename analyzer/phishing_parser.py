import json
import re
import random

class PhishingAnalyzer:
    def __init__(self):
        # Mock reputation database for simulation purposes
        self.known_bad_domains = ["paypa1.com", "microsoft-support.xyz", "secure-login-update.info", "malicious.com"]
        self.suspicious_keywords = ["urgent", "password reset", "account suspended", "verify your identity", "invoice attached"]
        
    def analyze_email(self, email_data):
        """
        Analyzes an email sample and returns an IOC report with a risk score.
        email_data: dict containing sender, subject, body, attachments, links
        """
        risk_score = 0
        findings = []
        
        # 1. Sender Analysis
        sender = email_data.get("sender", "")
        domain = sender.split("@")[-1] if "@" in sender else ""
        if domain in self.known_bad_domains:
            risk_score += 40
            findings.append(f"Sender domain ({domain}) is known to be malicious.")
        elif domain.endswith(".xyz") or domain.endswith(".info"):
            risk_score += 20
            findings.append(f"Suspicious TLD used in sender domain ({domain}).")
            
        # 2. Subject and Body Keyword Analysis
        content = (email_data.get("subject", "") + " " + email_data.get("body", "")).lower()
        for kw in self.suspicious_keywords:
            if kw in content:
                risk_score += 15
                findings.append(f"Suspicious keyword found: '{kw}'")
                
        # 3. Link Analysis
        links = email_data.get("links", [])
        for link in links:
            if any(bad_domain in link for bad_domain in self.known_bad_domains):
                risk_score += 30
                findings.append(f"Malicious link detected: {link}")
            elif not link.startswith("https"):
                risk_score += 10
                findings.append(f"Insecure link (HTTP) detected: {link}")
                
        # 4. Attachment Analysis
        attachments = email_data.get("attachments", [])
        dangerous_extensions = [".exe", ".scr", ".vbs", ".bat", ".zip", ".iso"]
        for att in attachments:
            if any(att.endswith(ext) for ext in dangerous_extensions):
                risk_score += 25
                findings.append(f"Dangerous attachment type detected: {att}")
                
        # Cap score at 100
        risk_score = min(risk_score, 100)
        
        severity = "Low"
        if risk_score > 70:
            severity = "High"
        elif risk_score > 40:
            severity = "Medium"
            
        return {
            "risk_score": risk_score,
            "severity": severity,
            "findings": findings,
            "iocs_extracted": {
                "sender": sender,
                "links": links,
                "attachments": attachments
            }
        }

if __name__ == "__main__":
    analyzer = PhishingAnalyzer()
    
    sample_email = {
        "sender": "security@microsoft-support.xyz",
        "subject": "URGENT: Password Reset Required",
        "body": "Your account has been suspended. Please click the link to verify your identity.",
        "links": ["http://microsoft-support.xyz/login"],
        "attachments": ["invoice_update.zip"]
    }
    
    report = analyzer.analyze_email(sample_email)
    print(json.dumps(report, indent=4))
