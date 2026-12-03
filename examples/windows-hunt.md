# Windows hunt report

Offline evidence; all findings require analyst review.

## WIN-001: Office application spawned a shell
Severity: medium; ATT&CK: T1059
Evidence: LAB-WIN01:1

## WIN-002: PowerShell encoded command
Severity: medium; ATT&CK: T1059.001
Evidence: LAB-WIN01:1

## WIN-005: Office-spawned shell made a network connection
Severity: high; ATT&CK: T1059
Evidence: LAB-WIN01:1, LAB-WIN01:2

## WIN-003: Rundll32 script protocol
Severity: high; ATT&CK: T1218.011
Evidence: LAB-WIN01:3

## WIN-004: Scheduled task creation
Severity: medium; ATT&CK: T1053.005
Evidence: LAB-WIN01:4

## WIN-004: Scheduled task creation
Severity: medium; ATT&CK: T1053.005
Evidence: LAB-WIN01:8

## Visibility and limits
- Hunt leads are not confirmed intrusions.
- No parent-chain reconstruction beyond supplied ParentImage.
- Network correlation requires matching host and ProcessGuid within five minutes.
