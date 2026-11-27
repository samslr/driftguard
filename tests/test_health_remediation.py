import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import Store


class GatewayHealthRemediationTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.database = Path(scratch.name) / "rehearsal.db"
        self.store = Store(self.database)
        self.path = self.store.files.root / "gateway.json"
        obj = json.loads(self.path.read_bytes())
        obj["logging"]["level"] = "DEBUG"
        obj["service"]["timeout_seconds"] = 90
        # Different whitespace from an engine write exercises exact snapshot recovery.
        self.before = json.dumps(obj, separators=(",", ":")).encode()
        self.path.write_bytes(self.before)
        self.store.scan("gateway")
        self.timeout_id = next(i["id"] for i in self.store.state()["incidents"]
                               if i["path"] == "/service/timeout_seconds")
        self.store.toggle("gateway_health", True)
        self.store.toggle("automatic", True)
        self.probed = []

    def observe_health(self, expected_digest):
        current = self.path.read_bytes()
        self.assertEqual(hashlib.sha256(current).hexdigest(), expected_digest)
        self.probed.append(current)

    def fail_on_fixed_level(self, expected_digest):
        self.observe_health(expected_digest)
        if json.loads(self.probed[-1])["logging"]["level"] == "INFO":
            raise ValueError("Gateway health returned 503 for INFO.")

    def scheduled(self):
        return self.store.scan("gateway", source="Scheduled")

    def latest_fix(self):
        return next(op for op in self.store.state()["operations"]
                    if op["action"] in {"Approved remediation", "Automatic remediation"})

    def assert_timeout_pending(self):
        incidents = self.store.state()["incidents"]
        timeout = next(i for i in incidents if i["path"] == "/service/timeout_seconds")
        self.assertEqual((timeout["id"], timeout["actual"], timeout["policy"]),
                         (self.timeout_id, "90", "Approval required"))

    def test_automatic_fix_checks_exact_live_bytes_before_and_after(self):
        with patch("engine.verify_gateway_health", side_effect=self.observe_health):
            self.scheduled()
        after = self.path.read_bytes()
        self.assertEqual(self.probed, [self.before, after])
        expected = json.loads(self.before)
        expected["logging"]["level"] = "INFO"
        self.assertEqual(json.loads(after), expected)
        self.assertEqual(self.latest_fix()["status"], "Verified")
        self.assert_timeout_pending()

    def test_manual_approval_checks_health_before_any_file_write(self):
        plan = self.store.preview("gateway")
        with patch("engine.verify_gateway_health", side_effect=ValueError("Unavailable")) as probe:
            with patch.object(self.store.files, "replace") as replace:
                with self.assertRaises(ValueError):
                    self.store.apply("gateway", plan["id"])
                replace.assert_not_called()
        probe.assert_called_once_with(hashlib.sha256(self.before).hexdigest())
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(self.latest_fix()["status"], "Failed")
        self.assert_timeout_pending()

    def test_recovered_snapshot_and_hold_survive_restart_and_allow_explicit_retry(self):
        with patch("engine.verify_gateway_health", side_effect=self.fail_on_fixed_level):
            self.scheduled()
        self.assertEqual(len(self.probed), 3)
        self.assertEqual(self.probed[0], self.before)
        self.assertNotEqual(self.probed[1], self.before)
        self.assertEqual(self.probed[2], self.before)
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(self.latest_fix()["status"], "Rollback recovered")
        self.assertIn("Rollback recovered", self.store.audit_csv())
        self.assert_timeout_pending()
        previous = self.store.state()["operations"]
        self.store = Store(self.database)
        self.store.toggle("gateway_health", True)
        self.store.toggle("automatic", True)
        with patch("engine.verify_gateway_health", side_effect=self.observe_health) as probe:
            self.scheduled()
            self.scheduled()
            probe.assert_not_called()
            self.assertEqual(self.store.state()["operations"], previous)
            self.store.scan("gateway", source="Manual")
        self.assertEqual(self.latest_fix()["status"], "Verified")
        self.assertEqual(json.loads(self.path.read_bytes())["logging"]["level"], "INFO")
        self.assert_timeout_pending()

    def test_failed_recovery_probe_preserves_bytes_and_records_health_failure(self):
        def unavailable_after_write(expected_digest):
            self.observe_health(expected_digest)
            if len(self.probed) > 1:
                raise ValueError("Health unavailable.")
        with patch("engine.verify_gateway_health", side_effect=unavailable_after_write):
            self.scheduled()
        self.assertEqual(len(self.probed), 3)
        self.assertEqual(self.probed[-1], self.before)
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(self.latest_fix()["status"], "Recovery failed")
        self.assertIn("Recovery failed", self.store.audit_csv())
        self.assert_timeout_pending()

    def test_recovery_preserves_concurrent_external_edit(self):
        edited = json.loads(self.before)
        edited["service"]["port"] = 8123
        external = json.dumps(edited).encode()
        def concurrent_edit(expected_digest):
            self.observe_health(expected_digest)
            if len(self.probed) == 2:
                self.path.write_bytes(external)
                raise ValueError("Concurrent gateway change.")
        with patch("engine.verify_gateway_health", side_effect=concurrent_edit):
            self.scheduled()
        self.assertEqual(self.path.read_bytes(), external)
        self.assertEqual(self.latest_fix()["status"], "Recovery failed")
        self.assert_timeout_pending()

    def test_suppression_expires_on_live_baseline_or_policy_change(self):
        for changed in ("live", "baseline", "policy"):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                store = Store(Path(directory) / "records.db")
                gateway_path = store.files.root / "gateway.json"
                gateway_path.write_bytes(self.before)
                store.toggle("gateway_health", True)
                store.toggle("automatic", True)
                with patch("engine.verify_gateway_health", side_effect=ValueError("Unavailable")) as blocked:
                    store.scan("gateway", source="Scheduled")
                    store.scan("gateway", source="Scheduled")
                    blocked.assert_called_once()
                if changed == "live":
                    gateway_path.write_bytes(self.before + b"\n")
                elif changed == "baseline":
                    svc = next(s for s in store.state()["services"] if s["id"] == "gateway")
                    base = json.loads(svc["baseline"])
                    base["features"]["maintenance_mode"] = True
                    store.approve_baseline("gateway", json.dumps(base), svc["version"])
                else:
                    rules = store.files.root / "rules.json"
                    rules.write_bytes(rules.read_bytes() + b"\n")
                with patch("engine.verify_gateway_health") as recovered:
                    store.scan("gateway", source="Scheduled")
                    self.assertEqual(recovered.call_count, 2)
                self.assertEqual(store.state()["operations"][0]["status"], "Verified")
                self.assertEqual(json.loads(gateway_path.read_bytes())["logging"]["level"], "INFO")

    def test_interrupted_health_required_fix_cannot_pass_on_disk_bytes_alone(self):
        def interrupt_after_write(expected_digest):
            self.observe_health(expected_digest)
            if len(self.probed) == 2:
                raise KeyboardInterrupt
        with patch("engine.verify_gateway_health", side_effect=interrupt_after_write):
            with self.assertRaises(KeyboardInterrupt):
                self.scheduled()
        self.assertEqual(json.loads(self.path.read_bytes())["logging"]["level"], "INFO")
        self.assertEqual(self.latest_fix()["status"], "Pending")
        with patch("engine.verify_gateway_health", side_effect=self.fail_on_fixed_level):
            self.store = Store(self.database)
        self.assertEqual(self.latest_fix()["status"], "Rollback recovered")
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assert_timeout_pending()

    def test_checks_are_opt_in_and_gateway_only(self):
        self.store.toggle("gateway_health", False)
        with patch("engine.verify_gateway_health") as probe:
            self.scheduled()
            probe.assert_not_called()
        self.store.toggle("gateway_health", True)
        worker = self.store.files.root / "worker.json"
        obj = json.loads(worker.read_bytes())
        obj["logging"]["level"] = "DEBUG"
        worker.write_bytes(json.dumps(obj).encode())
        with patch("engine.verify_gateway_health") as probe:
            self.store.scan("worker", source="Scheduled")
            probe.assert_not_called()
        self.assertEqual(json.loads(worker.read_bytes())["logging"]["level"], "INFO")


if __name__ == "__main__":
    unittest.main()
