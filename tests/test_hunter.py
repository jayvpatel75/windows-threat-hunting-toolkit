import copy
import json
from pathlib import Path
import tempfile
import unittest

from hunter import hunt, load_events, normalize


def event(record=1, event_type=1, **data):
    row = {"Computer": "LAB-WIN01", "EventRecordID": record, "EventID": event_type,
           "UtcTime": "2026-12-01 10:00:00.000", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
           "ParentImage": r"C:\Program Files\Microsoft Office\WINWORD.EXE", "ProcessGuid": "{one}",
           "CommandLine": "powershell.exe -NoProfile"}
    row.update(data)
    return normalize(row)


class WindowsHunts(unittest.TestCase):
    def rules(self, rows):
        return [x["rule_id"] for x in hunt(rows)["findings"]]

    def test_office_shell(self):
        self.assertIn("WIN-001", self.rules([event()]))

    def test_benign_parent(self):
        self.assertEqual([], self.rules([event(ParentImage="explorer.exe")]))

    def test_encoded_switch_case_and_abbreviations(self):
        for switch in ("-enc", "-EncodedCommand", "-e", "/ENC"):
            with self.subTest(switch=switch):
                self.assertIn("WIN-002", self.rules([event(CommandLine=f"powershell.exe {switch} Zg==")]))

    def test_switch_in_quoted_text_is_a_known_false_positive(self):
        # Regex matches tokens rather than parsing PowerShell syntax. Preserve this limitation.
        self.assertIn("WIN-002", self.rules([event(CommandLine='powershell.exe -Command "Write-Output -enc Zg=="')]))

    def test_non_powershell_not_encoded(self):
        self.assertNotIn("WIN-002", self.rules([event(Image="backup.exe", CommandLine="backup.exe -enc a")]))

    def test_rundll32(self):
        self.assertIn("WIN-003", self.rules([event(Image="rundll32.exe", CommandLine='rundll32.exe javascript:"demo"')]))

    def test_normal_rundll32(self):
        self.assertEqual([], self.rules([event(Image="rundll32.exe", CommandLine="rundll32.exe shell32.dll,Control_RunDLL")]))

    def test_scheduled_task(self):
        self.assertIn("WIN-004", self.rules([event(Image="schtasks.exe", CommandLine="schtasks.exe /Create /TN Demo")]))

    def test_task_query_not_creation(self):
        self.assertEqual([], self.rules([event(Image="schtasks.exe", CommandLine="schtasks.exe /Query")]))

    def test_network_join_and_order(self):
        process = event()
        network = event(2, 3, UtcTime="2026-12-01T10:01:00Z")
        report = hunt([network, process])
        chain = next(x for x in report["findings"] if x["rule_id"] == "WIN-005")
        self.assertEqual(["LAB-WIN01:1", "LAB-WIN01:2"], chain["evidence_ids"])

    def test_network_host_guid_and_window_boundaries(self):
        for overrides in ({"Computer": "OTHER"}, {"ProcessGuid": "{other}"}, {"ProcessGuid": ""},
                          {"UtcTime": "2026-12-01T10:05:01Z"}, {"UtcTime": "2026-12-01T09:59:59Z"}):
            with self.subTest(overrides=overrides):
                self.assertNotIn("WIN-005", self.rules([event(), event(2, 3, **overrides)]))
        self.assertIn("WIN-005", self.rules([event(), event(2, 3, UtcTime="2026-12-01T10:05:00Z")]))

    def test_same_guid_on_other_host_does_not_overwrite(self):
        rows = [event(), event(1, Computer="OTHER", UtcTime="2026-12-01T10:00:01Z"), event(2, 3, UtcTime="2026-12-01T10:00:02Z")]
        chain = [x for x in hunt(rows)["findings"] if x["rule_id"] == "WIN-005"]
        self.assertEqual(["LAB-WIN01:1", "LAB-WIN01:2"], chain[0]["evidence_ids"])

    def test_duplicate_refs_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "logs.json"
            row = {"Computer": "H", "EventRecordID": 1, "EventID": 1, "UtcTime": "2026-12-01T00:00:00Z"}
            path.write_text(json.dumps([row, row]))
            with self.assertRaises(ValueError):
                load_events(path)

    def test_native_xml(self):
        xml = '''<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID><TimeCreated SystemTime="2026-12-01T10:00:00Z"/><EventRecordID>42</EventRecordID><Computer>XMLHOST</Computer></System><EventData><Data Name="Image">cmd.exe</Data><Data Name="ParentImage">winword.exe</Data></EventData></Event></Events>'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.xml"
            path.write_text(xml)
            rows = load_events(path)
            self.assertEqual("XMLHOST:42", rows[0]["id"])
            self.assertIn("WIN-001", self.rules(rows))

    def test_stable_ids_and_no_mutation(self):
        rows = [event()]
        original = copy.deepcopy(rows)
        self.assertEqual(hunt(rows), hunt(rows))
        self.assertEqual(original, rows)

    def test_missing_required_field(self):
        with self.assertRaises(ValueError):
            normalize({"EventID": 1})

    def test_non_object_and_null_payload_rejected(self):
        for row in (None, [], {"EventID": 1, "EventData": None}):
            with self.subTest(row=row), self.assertRaises(ValueError):
                normalize(row)

    def test_fixture_expected_rule_event_pairs(self):
        root = Path(__file__).resolve().parents[1]
        report = hunt(load_events(root / "data/sysmon-demo.json"))
        actual = sorted((f["rule_id"], f["evidence_ids"][-1]) for f in report["findings"])
        expected = json.loads((root / "data/expected.json").read_text())
        self.assertEqual([list(x) for x in actual], expected)


if __name__ == "__main__":
    unittest.main()
