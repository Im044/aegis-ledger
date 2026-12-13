---
id: soc-cred-brute-force
name: Credential Brute Force & Password Spray Investigation
tactics:
  - TA0006 Credential Access
  - TA0001 Initial Access
techniques:
  - T1110
  - T1078
tags:
  - windows_event
  - entra_id
  - brute
  - password
  - logon
  - signin
  - 4625
  - mfa
severity_floor: medium
kql_query: "SigninLogs | union SecurityEvent | where IPAddress == '{src_ip}' or TargetUserName == '{user}' | summarize count() by bin(TimeGenerated, 5m), ResultType, AppDisplayName"
splunk_query: "index=auth (src_ip=\"{src_ip}\" OR user=\"{user}\") | stats count values(signature) by _time, src_ip, user, host"
osquery: "SELECT username, host, time, type FROM last WHERE host = '{host}' OR username = '{user}';"
containment_actions:
  - Block offending source IP `{src_ip}` at perimeter WAF/IdP conditional access.
  - Revoke active refresh tokens and enforce MFA re-authentication for `{user}`.
  - Audit successful sign-ins from `{src_ip}` within +/- 24 hours for post-compromise activity.
---

# Credential Brute Force & Password Spray Investigation

Investigates sustained failed authentication bursts (`EventID 4625`, Entra ID failed sign-ins) followed by anomalous successful access or MFA fatigue.

## Triage Workflow
1. Pivot on `{src_ip}` across Entra ID, VPN, and Windows Domain Controllers to distinguish single-account brute force from horizontal password spray.
2. Verify whether any `Success` event immediately followed repeated `Failure` events for `{user}`.
3. Correlate host-level execution or privilege changes on `{host}` within the correlation window.
