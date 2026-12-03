# Case study: Office-to-shell investigation

## Hypothesis
An Office process launching PowerShell and making a network connection may indicate script execution following document interaction.

## Evidence and findings
- `LAB-WIN01:1`: WINWORD.EXE is the reported parent of PowerShell; the command contains an encoded-command argument. WIN-001 and WIN-002 fire.
- `LAB-WIN01:2`: the same host and ProcessGuid produce a network event one minute later. WIN-005 connects both event references.
- `LAB-WIN02:2` deliberately reuses the GUID on another host. It must not join the first host's process.
- `LAB-WIN01:10` occurs six minutes later and is outside the defined window. Its exclusion is a visibility limitation, not proof of benign activity.
- `LAB-WIN01:8` is approved backup task creation. WIN-004 still fires because authorization is not available in Sysmon command text.

## Analyst decision
Escalate the Office shell chain for validation. Obtain the original document, full process ancestry, signatures/hashes, user context, DNS/proxy evidence, and change records. The synthetic command and example network address do not establish a real infection or exfiltration.

## Executive summary
A lab workstation showed Office launching a scripting process that then connected to a network destination. The sequence warrants investigation, but the supplied telemetry cannot confirm compromise or data loss. Validate whether the activity was authorized and collect surrounding endpoint and network evidence before containment decisions.

## Tuning tradeoff
Blanket suppression of schtasks from management software would reduce one lab false positive but could hide abuse of that software. Add narrowly scoped authorization context and regression cases rather than treating the parent name as trusted.
