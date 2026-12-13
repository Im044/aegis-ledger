---
id: soc-cloud-iam-privesc
name: Cloud IAM & Directory Privilege Escalation
tactics:
  - TA0004 Privilege Escalation
  - TA0003 Persistence
techniques:
  - T1098
  - T1078
tags:
  - cloud_trail
  - entra_id
  - iam
  - privilege
  - escalation
  - policy
  - role
  - admin
severity_floor: high
kql_query: "AuditLogs | where TargetResources has '{user}' or InitiatedBy has '{src_ip}' | where OperationName has_any ('Add member to role', 'Update application', 'Consent to application')"
splunk_query: "index=cloudtrail (src_ip=\"{src_ip}\" OR user=\"{user}\") eventName IN (\"AttachUserPolicy\", \"PutUserPolicy\", \"CreateAccessKey\", \"AssumeRole\") | table _time, user, src_ip, eventName, requestParameters"
osquery: "SELECT * FROM users WHERE username = '{user}';"
containment_actions:
  - Detach unauthorized inline/managed IAM policies and deactivate newly minted access keys for `{user}`.
  - Remove `{user}` from privileged directory roles and require hardware-backed MFA reset.
  - Snapshot CloudTrail and Entra AuditLogs around the escalation timestamp for forensic preservation.
---

# Cloud IAM & Directory Privilege Escalation

Detects unauthorized IAM policy attachment, privileged role assignment, or access key creation following suspicious sign-ins.

## Triage Workflow
1. Confirm whether `{user}` had an approved change ticket for IAM/role modification.
2. Inspect `AttachUserPolicy`, `PutRolePolicy`, or Entra `Add member to role` targets for wildcard (`*`) administrative permissions.
3. Check whether `{src_ip}` matches corporate egress or an unrecognized autonomous system.
