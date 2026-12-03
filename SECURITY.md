# Security and data handling

This is an offline portfolio lab, not an EDR, SIEM, incident-response service, or production protection control.
Only use authorized exports. Keep real telemetry in `private-data/`, which is ignored by Git.
Generated `reports/` can contain sensitive original evidence and should remain local.
All committed fixtures and example reports are synthetic; private telemetry is never required to run a demo.
Tools read files and write reports; they do not execute observed commands or change cloud resources.
Do not put credentials or personal telemetry in public issues. Report implementation problems with a minimal synthetic reproduction.
