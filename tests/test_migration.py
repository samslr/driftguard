import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from engine import Store


class LegacyMigrationTest(unittest.TestCase):
    def test_original_schema_custom_values_audit_and_snapshot_survive(self):
        base = {"service": {"port": 9100}, "custom": "approved"}
        live = {"service": {"port": 9200}, "custom": "edited"}
        # An empty JSON object was a valid pre-fix configuration in the original app.
        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder) / "driftguard.db"
            with closing(sqlite3.connect(database)) as db, db:
                db.execute("CREATE TABLE config(id INTEGER PRIMARY KEY CHECK(id=1),baseline TEXT NOT NULL,live TEXT NOT NULL,backup TEXT)")
                db.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY,time TEXT NOT NULL,action TEXT NOT NULL,details TEXT NOT NULL)")
                db.execute("INSERT INTO config VALUES(1,?,?,?)", (json.dumps(base), json.dumps(live), "{}"))
                db.execute("INSERT INTO audit VALUES(1,'2025-04-20','scan','Original entry')")
            first = Store(database)
            state = first.state()
            self.assertEqual(json.loads(state["services"][0]["baseline"]), base)
            self.assertEqual(json.loads(state["services"][0]["live"]), live)
            self.assertIn("Original entry", first.audit_csv())
            imported = state["operations"][0]
            self.assertTrue(imported["rollback_available"])
            first.rollback("gateway", imported["id"])
            fresh = Store(database)
            state = fresh.state()
            self.assertEqual(json.loads(state["services"][0]["live"]), {})
            self.assertEqual(state["services"][0]["version"], 1)
            self.assertEqual(len([op for op in state["operations"] if op["action"] == "Legacy remediation"]), 1)
            self.assertFalse(any(op["rollback_available"] for op in state["operations"]))
            self.assertEqual(fresh.audit_csv().count("Original entry"), 1)

