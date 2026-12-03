# Windows Threat Hunting Toolkit

[![Tests](https://github.com/jayvpatel75/windows-threat-hunting-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/jayvpatel75/windows-threat-hunting-toolkit/actions/workflows/tests.yml)

Investigate suspicious Windows process activity using exported Sysmon telemetry. Five focused hunts produce evidence-linked JSON and Markdown reports, including a process-to-network correlation.

**Scope:** AI-assisted defensive portfolio lab. Committed data is synthetic. Findings are investigation leads, not confirmed compromises. No malware execution, Falcon access, or paid SIEM is needed.

## Run in two minutes

Python 3.11+; no third-party runtime dependencies. Run from this repository directory:

```sh
python hunter.py data/sysmon-demo.json --output reports/windows-hunt.json
python -m unittest discover -s tests -v
```

Expected demo result: **12 events and 6 findings across 5 rules**. One scheduled-task finding is an intentional benign administrative example. Compare [expected findings](data/expected.json), [labels](data/labels.json), and the [example report](examples/windows-hunt.md).

## Hunting logic

| Rule | Hypothesis / observed pattern | ATT&CK | Common false positive |
|---|---|---|---|
| WIN-001 | Office directly spawns a shell or script interpreter | T1059 | Office automation |
| WIN-002 | PowerShell command includes an encoded-command switch | T1059.001 | Encoded administration; quoted switch text |
| WIN-003 | Rundll32 command contains a script protocol | T1218.011 | Testing and unusual legacy workflows |
| WIN-004 | schtasks command includes `/Create` | T1053.005 | Approved scheduled jobs |
| WIN-005 | WIN-001 process makes a network connection within 5 minutes | T1059 | Approved Office integration |

Rule logic is in [hunter.py](hunter.py); tests cover time boundaries, out-of-order events, GUID/host separation, negative examples, native XML, and stable evidence references.

```mermaid
flowchart LR
  A[Sysmon JSON or XML export] --> B[Normalize and validate]
  B --> C[Single-event hunts]
  B --> D[Host plus ProcessGuid correlation]
  C --> E[JSON and Markdown report]
  D --> E
  E --> F[Analyst reviews original evidence]
```

## Bring your own authorized logs

Accepts a JSON array, `{ "events": [...] }`, or native Sysmon XML export, including XML namespaces. JSON fields are documented by the fixture: `Computer`, `EventRecordID`, `EventID`, `UtcTime`, `Image`, `ParentImage`, `CommandLine`, `ProcessGuid`. Native XML reads `System` and `EventData`.

On Windows with Sysmon already configured, export without changing logging settings:

```powershell
wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml /e:Events > private-data/sysmon.xml
python hunter.py private-data/sysmon.xml --output reports/private-hunt.json
```

Create `private-data/` first. Do not upload real logs. `.evtx` binary parsing is outside this version; export XML instead. Sysmon network Event ID 3 must have been enabled when activity occurred. Missing telemetry cannot be reconstructed.

## Investigation and interview material

- [Case study and executive summary](docs/case-study.md)
- [Five-minute demo and interview questions](docs/interview-guide.md)
- [Report contract](docs/report-contract.md)
- [Validation results](docs/validation.md)

Use the companion [AI assistant](https://github.com/jayvpatel75/evidence-based-ai-investigation-assistant) to draft notes from the output. The [AWS hunt lab](https://github.com/jayvpatel75/aws-identity-hunt-lab) demonstrates the cloud identity side of the portfolio.

## Limits and next steps

Regex-based command matching does not parse Windows shell syntax, decode payloads, validate signatures, or establish malicious intent. Spoofed process names and unlogged activity can evade these rules. Office network correlation does not follow arbitrary descendants. Data is held in memory; this is not a high-volume streaming system. No macOS or Linux telemetry is implemented.

Next improvements: validate against an independently labeled authorized lab capture, add signer/hash context, and measure tuning tradeoffs before adding allowlists. The current fixtures are small behavior tests and cannot establish real-world accuracy.

## Sources

- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [MITRE PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE Rundll32](https://attack.mitre.org/techniques/T1218/011/)
- [MITRE Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)

MIT license. Designed and implemented with AI assistance; review the code and reproduce the investigation before presenting it as your work.
