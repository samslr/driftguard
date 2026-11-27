import json
import unittest
from pathlib import Path

from policy import apply_decisions, compare, decisions, load_rules, parse_config


SAMPLES = Path(__file__).resolve().parents[1] / "samples"
AUTO = "Auto-remediate"
APPROVAL = "Approval required"
REPORT = "Report only"


def rule(path, policy, service="*", severity="Medium"):
    return {"path": path, "service": service, "severity": severity,
            "policy": policy, "reason": "Test policy."}


def evaluate(baseline, live, *rules, service="gateway"):
    index = load_rules(json.dumps({"rules": rules}))
    return decisions(baseline, live, index, service)


class PolicyTests(unittest.TestCase):
    def test_strict_json(self):
        self.assertEqual(parse_config(b"\xef\xbb\xbf{}"), {})
        for raw in ('[]', '{"x":1,}', '{"x":{"n":1,"n":2}}',
                    '{"n":NaN}', '{"n":Infinity}', '{"n":1e999}', b'{"x":"\xff"}',
                    r'{"x":"\ud800"}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_config(raw)

    def test_original_compare_types_and_ordered_lists(self):
        changes = compare({"a": {"b": False}, "c": [1, 2]}, {"a": {"b": 0}, "c": [2, 1]})
        self.assertEqual(changes, [(("a", "b"), "Modified", "false", "0"),
                                   (("c",), "Modified", "[1, 2]", "[2, 1]")])

    def test_nested_mixed_policy_missing_subtree(self):
        baseline = {"k": {"a": 0, "b": None, "c": {}, "d": 4}}
        live = {}
        rows = evaluate(baseline, live, rule("/k/a", AUTO), rule("/k/b", APPROVAL),
                        rule("/k/c", AUTO))
        self.assertEqual([r["kind"] for r in rows], ["Missing"] * 4)
        self.assertEqual([r["policy"] for r in rows], [AUTO, APPROVAL, AUTO, REPORT])
        self.assertEqual(apply_decisions(live, baseline, [r for r in rows if r["policy"] == AUTO]),
                         {"k": {"a": 0, "c": {}}})
        self.assertEqual(live, {})
        with self.assertRaisesRegex(ValueError, "report-only"):
            apply_decisions(live, baseline, rows)

    def test_nested_mixed_policy_added_subtree(self):
        baseline = {"keep": {}}
        live = {"keep": {"more": {"a": 1, "b": [], "c": {}}}}
        rows = evaluate(baseline, live, rule("/keep", AUTO), rule("/keep/more/b", APPROVAL))
        self.assertTrue(all(r["kind"] == "Added" for r in rows))
        self.assertEqual(apply_decisions(live, baseline, [r for r in rows if r["policy"] == AUTO]),
                         {"keep": {"more": {"b": []}}})
        self.assertEqual(apply_decisions(live, baseline, rows), baseline)
        self.assertEqual(len(live["keep"]["more"]), 3)

    def test_pointer_escaping_and_empty_keys(self):
        baseline = {"": {"a/b~1": 1, "—": "—"}}
        live = {"": {}}
        rows = evaluate(baseline, live, rule("", AUTO))
        self.assertEqual([r["path"] for r in rows], ["//a~1b~01", "//—"])
        self.assertEqual(apply_decisions(live, baseline, rows), baseline)

    def test_specificity_then_service_selector_and_default(self):
        rules = (rule("", AUTO, "gateway"), rule("/section", REPORT),
                 rule("/section", APPROVAL, "gateway"))
        baseline = {"section": {"a": 1}}
        rows = evaluate(baseline, {}, *rules)
        self.assertEqual(rows[0]["policy"], APPROVAL)
        self.assertIn("gateway at /section", rows[0]["reason"])
        self.assertEqual(evaluate(baseline, {}, *rules, service="worker")[0]["policy"], REPORT)

    def test_mixed_parent_type_replacement_fails_closed(self):
        rules = (rule("/p", AUTO), rule("/p/owner", APPROVAL, severity="High"))
        for baseline, live in (({"p": 1}, {"p": {"owner": "a", "on": True}}),
                               ({"p": {"owner": "a", "on": True}}, {"p": []})):
            with self.subTest(baseline=baseline):
                row, = evaluate(baseline, live, *rules)
                self.assertEqual((row["path"], row["policy"], row["severity"]), ("/p", REPORT, "High"))
                self.assertIn("/p/owner", row["reason"])
                with self.assertRaises(ValueError):
                    apply_decisions(live, baseline, [row])
        baseline, live = {"p": 0}, {"p": {"on": True}}
        self.assertEqual(apply_decisions(live, baseline, evaluate(baseline, live, *rules)), baseline)

    def test_ordered_array_cannot_override_protected_index(self):
        for baseline in ({}, {"list": [3, 2]}):
            row, = evaluate(baseline, {"list": [2, 3]}, rule("/list", AUTO), rule("/list/1", REPORT))
            self.assertEqual(row["policy"], REPORT)
            self.assertIn("/list/1", row["reason"])

    def test_duplicate_and_invalid_rules(self):
        invalid = ({"rules": {}}, {"rules": [{}]}, {"rules": [rule("/x", "Automatic")]},
                   {"rules": [rule("/x", AUTO), rule("/x", REPORT)]},
                   {"rules": [rule("/~2", AUTO)]}, {"rules": [rule("missing-slash", AUTO)]})
        for document in invalid:
            with self.subTest(document=document), self.assertRaises(ValueError):
                load_rules(json.dumps(document))

    def test_sample_rules_cover_demo(self):
        rules = load_rules((SAMPLES / "rules.json").read_bytes())
        for service in ("worker", "cache", "gateway"):
            sample = parse_config((SAMPLES / f"{service}.json").read_bytes())
            self.assertEqual(decisions(sample, sample, rules, service), [])
        live = parse_config((SAMPLES / "gateway.json").read_bytes())
        live["logging"].update(level="DEBUG", enabled=False)
        live["service"]["timeout_seconds"] = 90
        live["extra"] = None
        rows = decisions(sample, live, rules, "gateway")
        self.assertEqual({r["path"]: r["policy"] for r in rows},
                         {"/logging/level": AUTO, "/service/timeout_seconds": APPROVAL,
                          "/extra": REPORT, "/logging/enabled": REPORT})
        actual = apply_decisions(live, sample, [r for r in rows if r["policy"] == AUTO])
        self.assertEqual(actual["logging"], {"level": "INFO", "enabled": False})
        self.assertEqual(actual["service"]["timeout_seconds"], 90)
        self.assertIn("extra", actual)

    def test_stale_selected_value_is_rejected(self):
        baseline = {"x": 1}
        rows = evaluate(baseline, {"x": 2}, rule("/x", AUTO))
        with self.assertRaisesRegex(ValueError, "new scan"):
            apply_decisions({"x": 3}, baseline, rows)


if __name__ == "__main__":
    unittest.main()
