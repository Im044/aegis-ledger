---
id: soc-c2-beaconing-exfil
name: C2 Beaconing & Outbound Data Exfiltration
tactics:
  - TA0011 Command and Control
  - TA0010 Exfiltration
techniques:
  - T1071
  - T1041
tags:
  - firewall
  - sysmon
  - edr
  - c2
  - beacon
  - exfiltration
  - dns
  - network_download
severity_floor: high
kql_query: "DeviceNetworkEvents | where DeviceName =~ '{host}' or RemoteIP == '{src_ip}' | summarize TotalBytes=sum(SentBytes), Count=count() by RemoteIP, RemotePort, InitiatingProcessFileName"
splunk_query: "index=firewall (host=\"{host}\" OR src_ip=\"{src_ip}\") | stats sum(bytes_out) as total_out, count by src_ip, dst_ip, dst_port, action"
osquery: "SELECT pid, local_address, remote_address, remote_port, state FROM process_open_sockets WHERE remote_port IN (443, 8443, 4444, 8080);"
containment_actions:
  - Sinkhole/block external C2 destination IP(s) and domains at perimeter firewall and DNS resolver.
  - Isolate `{host}` and capture active socket table + DNS cache before termination.
  - Quantify outbound `bytes_out` volume for breach notification and DLP impact assessment.
---

# C2 Beaconing & Outbound Data Exfiltration

Covers periodic Command-and-Control beaconing (`Sysmon Event ID 3`, EDR network telemetry) and high-volume outbound transfers over application-layer channels.

## Triage Workflow
1. Analyze beacon interval regularity and JA3/TLS SNI anomalies from `{host}`.
2. Cross-reference destination IP reputation and check whether `{process_hash}` initiated the outbound socket.
3. Calculate total `bytes_out` to establish whether staging or exfiltration occurred.
