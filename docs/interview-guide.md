# Five-minute demonstration

1. State the Office-to-shell hypothesis and show the 12-event synthetic fixture.
2. Run the CLI, open the Markdown report, and trace WIN-005 to its two event IDs.
3. Explain why Computer and ProcessGuid are joined, rather than PID alone.
4. Show the approved backup finding and explain the false-positive tradeoff.
5. Run tests, then explain the 5-minute boundary and missing Event ID 3 limitation.

## Questions to practice
- Why is an encoded command suspicious but not inherently malicious? Administrators use it too; quoting also causes regex false positives.
- Why do timestamps matter? Correlation needs causal ordering and a bounded window; clock or collection issues affect confidence.
- What would you collect next? Ancestry, executable identity, user/change context, and DNS/proxy telemetry.
- What does the ATT&CK mapping prove? It describes a behavior category, not attribution or confirmed attacker intent.
- What did AI contribute? Code drafting and review; deterministic matching is inspectable, and results are reproducible.
- How would this scale? Streaming state keyed by host/GUID, bounded retention, schema validation, and measured query costs; this version is in-memory only.

Resume wording: Implemented five Sysmon hunting rules with host/ProcessGuid correlation, stable evidence references, and JSON/Markdown investigation reports; validated synthetic positive, negative, and boundary cases.
