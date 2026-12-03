"""Offline Sysmon hunting. Standard library only; never executes logged commands."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

RULES = {
    "WIN-001": ("Office application spawned a shell", "T1059", "medium"),
    "WIN-002": ("PowerShell encoded command", "T1059.001", "medium"),
    "WIN-003": ("Rundll32 script protocol", "T1218.011", "high"),
    "WIN-004": ("Scheduled task creation", "T1053.005", "medium"),
    "WIN-005": ("Office-spawned shell made a network connection", "T1059", "high"),
}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"}


def basename(value):
    return str(value or "").replace("\\", "/").rsplit("/", 1)[-1].lower()


def timestamp(value):
    result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result.astimezone(timezone.utc)


def normalize(row):
    """Accept documented flat JSON or native Sysmon XML converted to dictionaries."""
    if not isinstance(row, dict):
        raise ValueError("Sysmon records must be objects")
    system = row.get("System", {})
    data = row.get("EventData", row)
    if not isinstance(system, dict) or not isinstance(data, dict):
        raise ValueError("System and EventData must be objects")
    event_type = int(row.get("EventID", system.get("EventID", 0)))
    if event_type not in {1, 3}:
        return None
    host = row.get("Computer", system.get("Computer"))
    record = row.get("EventRecordID", system.get("EventRecordID"))
    time = data.get("UtcTime") or system.get("TimeCreated")
    if not host or record is None or not time:
        raise ValueError("Sysmon events require Computer, EventRecordID and UtcTime/TimeCreated")
    return {"id": f"{host}:{record}", "timestamp": timestamp(time).isoformat(),
            "host": str(host), "type": event_type, "data": data}


def load_events(path):
    path = Path(path)
    if path.suffix.lower() == ".xml":
        root = ET.parse(path).getroot()
        nodes = [root] if root.tag.split("}")[-1] == "Event" else list(root)
        rows = []
        for node in nodes:
            fields = {child.tag.split("}")[-1]: child for child in node}
            system = {child.tag.split("}")[-1]: child.text for child in fields["System"]}
            created = next((x for x in fields["System"] if x.tag.split("}")[-1] == "TimeCreated"), None)
            if created is not None:
                system["TimeCreated"] = created.attrib.get("SystemTime")
            rows.append({"System": system, "EventData": {d.attrib["Name"]: d.text or "" for d in fields.get("EventData", [])}})
    else:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
        rows = payload.get("events") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        raise ValueError("Expected an event array")
    events, seen = [], set()
    for row in rows:
        event = normalize(row)
        if event is not None:
            if event["id"] in seen:
                raise ValueError(f"Duplicate event reference: {event['id']}")
            seen.add(event["id"])
            events.append(event)
    return sorted(events, key=lambda x: (timestamp(x["timestamp"]), x["id"]))


def hunt(events):
    findings, office_shells = [], {}

    def emit(rule, evidence, actor):
        title, technique, severity = RULES[rule]
        ids = [e["id"] for e in evidence]
        digest = hashlib.sha256((rule + "|" + "|".join(ids)).encode()).hexdigest()[:12]
        findings.append({"id": f"{rule}-{digest}", "rule_id": rule, "title": title,
                         "technique": technique, "severity": severity, "actor": actor,
                         "evidence_ids": ids, "timestamp": evidence[-1]["timestamp"],
                         "status": "needs_review"})

    for event in sorted(events, key=lambda x: timestamp(x["timestamp"])):
        data = event["data"]
        image, parent = basename(data.get("Image")), basename(data.get("ParentImage"))
        command = str(data.get("CommandLine", ""))
        guid = str(data.get("ProcessGuid", "")).lower()
        key = (event["host"].lower(), guid)
        if event["type"] == 1:
            if parent in OFFICE and image in SHELLS:
                emit("WIN-001", [event], event["host"])
                if guid:
                    office_shells[key] = event
            if image in {"powershell.exe", "pwsh.exe"} and re.search(r"(?i)(?:^|\s)[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:\s|:)", command):
                emit("WIN-002", [event], event["host"])
            if image == "rundll32.exe" and re.search(r"(?i)(javascript|vbscript)\s*:", command):
                emit("WIN-003", [event], event["host"])
            if image == "schtasks.exe" and re.search(r"(?i)(?:^|\s)/create(?:\s|$)", command):
                emit("WIN-004", [event], event["host"])
        elif guid and key in office_shells:
            process = office_shells[key]
            delta = (timestamp(event["timestamp"]) - timestamp(process["timestamp"])).total_seconds()
            if 0 <= delta <= 300:
                emit("WIN-005", [process, event], event["host"])
    return {"schema_version": "1.0", "source": "windows", "events": events, "findings": findings,
            "limitations": ["Hunt leads are not confirmed intrusions.", "No parent-chain reconstruction beyond supplied ParentImage.",
                            "Network correlation requires matching host and ProcessGuid within five minutes."]}


def markdown(report):
    lines = ["# Windows hunt report", "", "Offline evidence; all findings require analyst review.", ""]
    for finding in report["findings"]:
        lines += [f"## {finding['rule_id']}: {finding['title']}",
                  f"Severity: {finding['severity']}; ATT&CK: {finding['technique']}",
                  "Evidence: " + ", ".join(finding["evidence_ids"]), ""]
    lines += ["## Visibility and limits", *[f"- {x}" for x in report["limitations"]]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("reports/hunt.json"))
    args = parser.parse_args()
    try:
        report = hunt(load_events(args.input))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        args.output.with_suffix(".md").write_text(markdown(report), encoding="utf-8")
    except (ValueError, KeyError, TypeError, OSError, ET.ParseError) as exc:
        parser.exit(2, f"Input/output error: {exc}\n")
    print(f"Analyzed {len(report['events'])} events; {len(report['findings'])} hunt leads -> {args.output}")


if __name__ == "__main__":
    main()
