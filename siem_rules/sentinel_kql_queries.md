# Microsoft Sentinel KQL Detection Rules

This document contains Kusto Query Language (KQL) queries for detecting the attacks simulated by our Log Generator.

## 1. Brute Force Detection (Event ID 4625)
Detects when a single user experiences 5 or more failed login attempts within a 5-minute window.

```kusto
SecurityEvent
| where EventID == 4625
| summarize FailedCount = count() by TargetAccount, IpAddress, bin(TimeGenerated, 5m)
| where FailedCount >= 5
| project TimeGenerated, TargetAccount, IpAddress, FailedCount
| sort by TimeGenerated desc
```

## 2. Suspicious PowerShell Execution (Event ID 4688)
Detects execution of PowerShell with suspicious flags like `-EncodedCommand`, `Bypass`, or `Hidden`.

```kusto
SecurityEvent
| where EventID == 4688
| where ProcessName =~ "powershell.exe" or ProcessName =~ "pwsh.exe"
| where CommandLine has_any ("-EncodedCommand", "-enc", "Bypass", "Hidden", "Net.WebClient", "DownloadString", "DownloadFile")
| project TimeGenerated, Account, Computer, ProcessName, CommandLine
```

## 3. Malware Detection by Antimalware (Event ID 1116)
Detects when Microsoft Defender (or simulated AV) quarantines a threat.

```kusto
SecurityEvent
| where EventID == 1116
| project TimeGenerated, Computer, Account, ThreatName, Action, FileName
| sort by TimeGenerated desc
```

## 4. Impossible Travel / Anomalous Login
*(Note: Requires Azure AD SigninLogs, but simulated logically here based on IP changes for the same user in a short timeframe)*

```kusto
SigninLogs
| summarize LoginCount = count(), UniqueIPs = dcount(IPAddress) by UserPrincipalName, bin(TimeGenerated, 10m)
| where UniqueIPs >= 2
| project TimeGenerated, UserPrincipalName, UniqueIPs
```
