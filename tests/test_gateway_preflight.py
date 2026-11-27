import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dashboard import render
from engine import Store, pretty


class GatewayPreflightTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Store(Path(directory.name) / "records.db")
        self.gateway = self.store.files.root / "gateway.json"
        self.original = self.gateway.read_bytes()

    def assert_baseline_unchanged(self, state):
        gateway = next(s for s in state["services"] if s["id"] == "gateway")
        self.assertEqual(gateway["version"], 1)
        self.assertEqual([v["version"] for v in gateway["versions"]], [1])
        self.assertEqual(json.loads(gateway["baseline"]), json.loads(self.original))

    def assert_diagnostic(self, message, field):
        self.assertIn(field, message)
        if field == "/service/timeout_seconds":
            self.assertIn("positive integer", message.lower())
        else:
            for level in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
                self.assertIn(level, message)

    def test_invalid_baselines_retain_version_and_file_and_record_field_reason(self):
        missing = object()
        cases = {
            ("service", "timeout_seconds"): (-5, 0, 1.0, True, "30", None, missing),
            ("logging", "level"): ("TRACE", "info", 20, [], None, missing),
        }
        for (section, key), values in cases.items():
            field = f"/{section}/{key}"
            for value in values:
                with self.subTest(field=field, value=value):
                    proposal = json.loads(self.original)
                    if value is missing:
                        del proposal[section][key]
                    else:
                        proposal[section][key] = value
                    last_event = self.store.state()["audit"][0]["id"]
                    with self.assertRaises(ValueError) as raised:
                        self.store.approve_baseline("gateway", pretty(proposal), 1)
                    self.assert_diagnostic(str(raised.exception), field)
                    self.assertEqual(self.gateway.read_bytes(), self.original)
                    state = self.store.state()
                    self.assert_baseline_unchanged(state)
                    new_events = [row for row in state["audit"] if row["id"] > last_event]
                    self.assertEqual(len(new_events), 1)
                    self.assertEqual(new_events[0]["service"], "gateway")
                    self.assertIn("reject", new_events[0]["action"].lower())
                    self.assert_diagnostic(new_events[0]["details"], field)

    def test_all_supported_logging_levels_and_minimum_timeout_can_be_approved(self):
        for version, level in enumerate(("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"), 1):
            with self.subTest(level=level):
                proposal = json.loads(self.original)
                proposal["logging"]["level"] = level
                proposal["service"]["timeout_seconds"] = 1
                self.store.approve_baseline("gateway", pretty(proposal), version)
                gateway = next(s for s in self.store.state()["services"] if s["id"] == "gateway")
                self.assertEqual(gateway["version"], version + 1)
                self.assertEqual(json.loads(gateway["baseline"]), proposal)
                self.assertEqual(self.gateway.read_bytes(), self.original)

    def write_gateway(self, level, timeout):
        obj = json.loads(self.original)
        obj["logging"]["level"] = level
        obj["service"]["timeout_seconds"] = timeout
        raw = pretty(obj).encode()
        self.gateway.write_bytes(raw)
        return raw

    def assert_repair_rejected(self, original, action):
        state = self.store.state()
        self.assert_baseline_unchanged(state)
        self.assertEqual(self.gateway.read_bytes(), original)
        self.assertEqual(len(state["operations"]), 1)
        op = state["operations"][0]
        self.assertEqual((op["action"], op["status"]), (action, "Failed"))
        self.assert_diagnostic(op["details"], "/service/timeout_seconds")
        failure = next(row for row in state["audit"] if action in row["action"] and "Failed" in row["action"])
        self.assert_diagnostic(failure["details"], "/service/timeout_seconds")
        self.assert_diagnostic(render(state, "test-token", service="gateway"), "/service/timeout_seconds")

    def test_manual_fix_rejects_invalid_report_only_timeout_before_write(self):
        rules_file = self.store.files.root / "rules.json"
        rules = json.loads(rules_file.read_bytes())
        timeout_rule = next(rule for rule in rules["rules"] if rule["path"] == "/service/timeout_seconds")
        timeout_rule["policy"] = "Report only"
        rules_file.write_text(pretty(rules), encoding="utf-8")
        original = self.write_gateway("DEBUG", -5)
        self.store.scan("gateway")
        plan = self.store.preview("gateway")
        self.assertEqual([row["path"] for row in plan["changes"]], ["/logging/level"])
        with patch.object(self.store.files, "replace") as replace:
            with self.assertRaises(ValueError) as raised:
                self.store.apply("gateway", plan["id"])
            replace.assert_not_called()
        self.assert_diagnostic(str(raised.exception), "/service/timeout_seconds")
        self.assert_repair_rejected(original, "Approved remediation")

    def test_automatic_fix_rejects_invalid_pending_timeout_before_write(self):
        original = self.write_gateway("DEBUG", -5)
        self.store.toggle("automatic", True)
        with patch.object(self.store.files, "replace") as replace:
            result = self.store.scan("gateway", source="Scheduled")
            replace.assert_not_called()
        self.assert_diagnostic(result, "/service/timeout_seconds")
        self.assert_repair_rejected(original, "Automatic remediation")

    def test_logging_fix_validates_repaired_value_and_preserves_timeout_incident(self):
        self.write_gateway("TRACE", 90)
        self.store.scan("gateway")
        timeout = next(i for i in self.store.state()["incidents"] if i["path"] == "/service/timeout_seconds")
        self.store.toggle("automatic", True)
        self.store.scan("gateway", source="Scheduled")
        state = self.store.state()
        self.assert_baseline_unchanged(state)
        live = json.loads(self.gateway.read_bytes())
        self.assertEqual((live["logging"]["level"], live["service"]["timeout_seconds"]), ("INFO", 90))
        self.assertEqual(state["operations"][0]["status"], "Verified")
        self.assertEqual([(i["id"], i["path"], i["policy"]) for i in state["incidents"]],
                         [(timeout["id"], "/service/timeout_seconds", "Approval required")])

    def test_worker_retains_its_own_configuration_contract(self):
        path = self.store.files.root / "worker.json"
        baseline = json.loads(path.read_bytes())
        baseline["logging"]["level"] = "TRACE"
        self.store.approve_baseline("worker", pretty(baseline), 1)
        self.store.toggle("automatic", True)
        self.store.scan("worker")
        self.assertEqual(json.loads(path.read_bytes()), baseline)
        self.assertEqual(self.gateway.read_bytes(), self.original)


if __name__ == "__main__":
    unittest.main()
