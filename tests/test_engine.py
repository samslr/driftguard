import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import Stale, Store, pretty


class EngineTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.database = self.root / "records.db"
        self.store = Store(self.database)
        self.path = self.root / "managed" / "gateway.json"

    def edit(self, level="DEBUG", timeout=90, enabled=False):
        obj = json.loads(self.path.read_bytes())
        obj["logging"].update(level=level, enabled=enabled)
        obj["service"]["timeout_seconds"] = timeout
        self.path.write_bytes(pretty(obj).encode())

    def plan(self):
        self.edit()
        self.store.scan("gateway")
        return self.store.preview("gateway")["id"]

    def query(self, sql):
        with self.store.transaction(False) as db:
            return [tuple(row) for row in db.execute(sql)]

    def test_mixed_repeat_scan_and_exact_rollback(self):
        self.edit()
        initial = self.path.read_bytes()
        self.store.scan("gateway")
        first = self.query("SELECT id,path,detected FROM incidents WHERE resolved IS NULL")
        self.store.scan("gateway")
        self.assertEqual(len(first), 3)
        self.assertEqual(first, self.query("SELECT id,path,detected FROM incidents WHERE resolved IS NULL"))
        self.store.toggle("automatic", True)
        self.store.scan("gateway")
        obj = json.loads(self.path.read_bytes())
        self.assertEqual(obj["logging"], {"level": "INFO", "enabled": False})
        self.assertEqual(obj["service"]["timeout_seconds"], 90)
        self.assertEqual(len(self.store.state()["incidents"]), 2)
        automatic = self.store.state()["operations"][0]["id"]
        plan = self.store.preview("gateway")
        self.assertEqual([c["path"] for c in plan["changes"]], ["/service/timeout_seconds"])
        self.store.apply("gateway", plan["id"])
        self.assertFalse(json.loads(self.path.read_bytes())["logging"]["enabled"])
        with self.assertRaises(Stale):
            self.store.rollback("gateway", automatic)
        manual = next(o for o in self.store.state()["operations"] if o["rollback_available"])
        self.store.rollback("gateway", manual["id"])
        self.store.rollback("gateway", automatic)
        self.assertEqual(self.path.read_bytes(), initial)
        self.assertEqual(len(self.store.state()["incidents"]), 3)

    def test_invalid_or_missing_file_does_not_close_incidents_or_reseed(self):
        self.plan()
        self.path.write_text("{", encoding="utf-8")
        self.store.scan("gateway")
        state = self.store.state()
        self.assertEqual(state["services"][0]["status"], "Invalid configuration")
        self.assertEqual(len(state["incidents"]), 3)
        self.assertIsNone(state["scans"][0]["count"])
        self.path.unlink()
        fresh = Store(self.database)
        self.assertEqual(fresh.state()["services"][0]["status"], "Missing file")
        self.assertFalse(self.path.exists())
        self.assertEqual(len(fresh.state()["incidents"]), 3)

    def test_invalid_rules_fail_closed_and_retain_open_incidents(self):
        self.plan()
        self.store.toggle("automatic", True)
        (self.path.parent / "rules.json").write_text('{"rules":false}', encoding="utf-8")
        before = self.path.read_bytes()
        self.store.scan("gateway")
        self.assertEqual(self.store.state()["services"][0]["status"], "Policy error")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(len(self.store.state()["incidents"]), 3)
        with self.assertRaises(Stale):
            self.store.preview("gateway")

    def test_stale_baseline_policy_and_raw_live_plans(self):
        ident = self.plan()
        raw = self.path.read_bytes()
        self.path.write_bytes(raw + b"\n")
        with self.assertRaises(Stale):
            self.store.apply("gateway", ident)
        self.assertEqual(self.path.read_bytes(), raw + b"\n")
        self.store.scan("gateway")
        ident = self.store.preview("gateway")["id"]
        rules = self.path.parent / "rules.json"
        rules.write_bytes(rules.read_bytes() + b"\n")
        with self.assertRaises(Stale):
            self.store.apply("gateway", ident)
        self.store.scan("gateway")
        ident = self.store.preview("gateway")["id"]
        base = json.loads(self.store.state()["services"][0]["baseline"])
        base["service"]["port"] = 8081
        self.store.approve_baseline("gateway", pretty(base), 1)
        with self.assertRaises(Stale):
            self.store.apply("gateway", ident)
        with self.assertRaises(Stale):
            self.store.approve_baseline("gateway", pretty(base), 1)
        self.assertEqual(self.query("SELECT status FROM operations"), [("Failed",)] * 3)
        fresh = Store(self.database)
        self.assertEqual(fresh.state()["services"][0]["version"], 2)
        self.assertEqual(len(fresh.state()["services"][0]["versions"]), 2)

    def test_write_and_post_replace_verification_failures(self):
        ident = self.plan()
        raw = self.path.read_bytes()
        with patch("managed.os.replace", side_effect=PermissionError("file is locked")):
            with self.assertRaisesRegex(ValueError, "No replacement"):
                self.store.apply("gateway", ident)
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(self.store.state()["operations"][0]["status"], "Failed")
        self.assertFalse(list(self.path.parent.glob(".driftguard-*.tmp")))
        ident = self.store.preview("gateway")["id"]
        real_replace = self.store.files.replace
        def interfere(filename, proposed, guard):
            real_replace(filename, proposed, guard)
            self.path.write_bytes(b'{"another_editor":true}')
        with patch.object(self.store.files, "replace", side_effect=interfere):
            with self.assertRaisesRegex(ValueError, "verification failed"):
                self.store.apply("gateway", ident)
        latest = self.store.state()["operations"][0]
        self.assertEqual(latest["status"], "Partial")
        self.assertIn("Partial", self.store.audit_csv())
        self.assertEqual(self.query("SELECT before_bytes FROM operations ORDER BY id DESC LIMIT 1")[0][0], raw)

    def test_interrupt_between_replace_and_commit_is_reconciled_on_restart(self):
        ident = self.plan()
        before = self.path.read_bytes()
        replace = self.store.files.replace
        def interrupt(filename, proposed, guard):
            replace(filename, proposed, guard)
            raise KeyboardInterrupt()
        with patch.object(self.store.files, "replace", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.store.apply("gateway", ident)
        self.assertEqual(self.query("SELECT status FROM operations"), [("Pending",)])
        fresh = Store(self.database)
        op = fresh.state()["operations"][0]
        self.assertEqual(op["status"], "Verified")
        self.assertTrue(op["rollback_available"])
        fresh.rollback("gateway", op["id"])
        self.assertEqual(self.path.read_bytes(), before)

    def test_replace_rechecks_after_backup_and_before_rename(self):
        ident = self.plan()
        replace = self.store.files.replace
        def edit_then_replace(filename, proposed, guard):
            self.edit(timeout=777)
            replace(filename, proposed, guard)
        with patch.object(self.store.files, "replace", side_effect=edit_then_replace):
            with self.assertRaises(Stale):
                self.store.apply("gateway", ident)
        self.assertEqual(json.loads(self.path.read_bytes())["service"]["timeout_seconds"], 777)
        self.assertEqual(self.store.state()["operations"][0]["status"], "Failed")

    def test_live_and_baseline_optimistic_edits(self):
        original = self.store.state()["services"][0]
        self.edit()
        with self.assertRaises(Stale):
            self.store.save_live("gateway", original["live"], original["live_hash"])
        with self.assertRaises(ValueError):
            self.store.approve_baseline("gateway", '["invalid root"]', 1)
        self.assertEqual(self.store.state()["services"][0]["version"], 1)

    def test_fixed_catalog_rejects_external_paths_and_linked_files(self):
        with self.assertRaises(ValueError):
            self.store.scan("../elsewhere")
        with self.assertRaises(ValueError):
            self.store.files.read("../gateway.json")
        external = self.root / "external.json"
        external.write_bytes(self.path.read_bytes())
        self.path.unlink()
        self.path.hardlink_to(external)
        self.store.scan("gateway")
        self.assertEqual(self.store.state()["services"][0]["status"], "Invalid configuration")
        self.assertEqual(self.path.read_bytes(), external.read_bytes())


if __name__ == "__main__":
    unittest.main()
