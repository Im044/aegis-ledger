---
id: soc-suspicious-process-exec
name: Suspicious Process & Encoded PowerShell Execution
tactics:
  - TA0002 Execution
  - TA0005 Defense Evasion
techniques:
  - T1059
  - T1027
tags:
  - sysmon
  - edr
  - windows_event
  - powershell
  - encoded_command
  - encoded
  - execution
  - process
  - 4688
severity_floor: high
kql_query: "DeviceProcessEvents | where DeviceName =~ '{host}' or SHA256 == '{process_hash}' | project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName"
splunk_query: "index=endpoint (host=\"{host}\" OR process_hash=\"{process_hash}\") | table _time, host, user, parent_process, process_name, command_line"
osquery: "SELECT pid, name, path, cmdline, parent, uid FROM processes WHERE name LIKE '%powershell%' OR path LIKE '%{host}%';"
containment_actions:
  - Network-isolate host `{host}` via EDR while preserving volatile memory and process tree telemetry.
  - Block process SHA-256 `{process_hash}` tenant-wide in EDR prevention policy.
  - Decode any Base64/obfuscated PowerShell script block and extract embedded C2 URLs or dropped payloads.
---

# Suspicious Process & Encoded PowerShell Execution

Investigates Sysmon Event ID 1 / Windows 4688 / EDR detections involving encoded PowerShell (`-enc`), script interpreters, or anomalous parent-child process trees.

## Triage Workflow
1. Inspect parent-child lineage (e.g., `WINWORD.EXE` or `services.exe` spawning `powershell.exe`).
2. Decode Base64 command-line payloads safely offline without executing network callbacks.
3. Pivot on `{process_hash}` across all endpoints to determine blast radius.
