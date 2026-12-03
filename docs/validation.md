# Validation

Validated locally on Windows with Python 3.14.7 on 2026-12-03.

- `python -m unittest discover -s tests -v`: **18 tests passed**.
- Demo CLI: **12 events, 6 findings across 5 rules**; exact rule/final-event pairs match `data/expected.json`.
- Native namespaced Sysmon XML parsing is exercised with an inline fixture.
- Positive/negative and timing-boundary checks cover host separation, missing/different GUIDs, delayed/earlier network events, and duplicate references.
- Approved backup task creation deliberately triggers WIN-004. Quoted encoded-switch text is another documented false-positive case.

These are small synthetic behavior and regression checks, not a production accuracy or throughput benchmark. No real intrusion, malware execution, EDR integration, or independent telemetry validation was performed.

GitHub Actions is configured for Python 3.11/3.14 on Windows and Ubuntu. Its status is separate from the local execution above; consult the workflow badge for remote results.
