"""Configuration comparison and deterministic, per-setting remediation policies."""

import json
import re
from copy import deepcopy


SEVERITIES = ("Low", "Medium", "High", "Critical")
POLICIES = ("Report only", "Approval required", "Auto-remediate")
ABSENT = "—"
_MISSING = object()


def encode(value):
    """Original stable representation, including JSON booleans and ordered lists."""
    return json.dumps(value, sort_keys=True, allow_nan=False)


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key {key!r}.")
        result[key] = value
    return result


def parse_config(raw):
    """Read one UTF-8 JSON object, accepting files saved with a UTF-8 BOM."""
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8-sig")
        value = json.loads(raw.removeprefix("\ufeff"), object_pairs_hook=_unique_keys)
        if not isinstance(value, dict):
            raise ValueError("The configuration must be a JSON object.")
        # Reject non-finite numbers (including overflow) and unpaired surrogates.
        json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")
        return value
    except RecursionError as exc:
        raise ValueError("The JSON structure is too deeply nested.") from exc


def compare(expected, actual, path=()):
    """Original comparison interface. Lists are ordered, atomic settings."""
    changes = []
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(expected.keys() | actual.keys()):
            location = (*path, key)
            if key not in expected:
                changes.append((location, "Added", ABSENT, encode(actual[key])))
            elif key not in actual:
                changes.append((location, "Missing", encode(expected[key]), ABSENT))
            else:
                changes.extend(compare(expected[key], actual[key], location))
    elif encode(expected) != encode(actual):
        changes.append((path, "Modified", encode(expected), encode(actual)))
    return changes


def pointer(path):
    return "".join("/" + key.replace("~", "~0").replace("/", "~1") for key in path)


def _parts(value):
    if value == "":
        return ()
    if not isinstance(value, str) or not value.startswith("/") or re.search(r"~(?![01])", value):
        raise ValueError(f"Invalid JSON Pointer {value!r}. Use /section/setting.")
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in value[1:].split("/"))


def load_rules(raw):
    """Index validated rules by (service selector, path segments)."""
    document = parse_config(raw)
    if set(document) != {"rules"} or not isinstance(document["rules"], list):
        raise ValueError("The policy file must contain a rules array.")
    required = {"service", "path", "severity", "policy", "reason"}
    index = {}
    for number, rule in enumerate(document["rules"], 1):
        if not isinstance(rule, dict) or set(rule) != required:
            raise ValueError(f"Rule {number} requires service, path, severity, policy and reason.")
        if rule["service"] not in ("*", "gateway", "worker", "cache"):
            raise ValueError(f"Rule {number} has an unknown service.")
        if rule["severity"] not in SEVERITIES or rule["policy"] not in POLICIES:
            raise ValueError(f"Rule {number} has an unknown severity or remediation policy.")
        if not isinstance(rule["reason"], str) or not rule["reason"].strip():
            raise ValueError(f"Rule {number} requires a reason to explain the decision.")
        key = (rule["service"], _parts(rule["path"]))
        if key in index:
            raise ValueError(f"Rule {number} duplicates another service and path.")
        index[key] = rule
    return index


def _classify(path, rules, service):
    for depth in range(len(path), -1, -1):
        prefix = path[:depth]
        rule = rules.get((service, prefix)) or rules.get(("*", prefix))
        if rule is not None:
            scope = rule["path"] or "(root)"
            return (rule["severity"], rule["policy"],
                    f'{rule["reason"]} Matched {rule["service"]} at {scope}.')
    return "Low", "Report only", "No policy rule covers this setting. Report the difference for review."


def _leaves(path, value):
    # An added or missing object can be repaired one setting at a time.
    if isinstance(value, dict) and value:
        for key in sorted(value):
            yield from _leaves((*path, key), value[key])
    else:
        yield path, value


def _descendants(path, value):
    if isinstance(value, dict):
        children = value.items()
    elif isinstance(value, list):
        children = enumerate(value)
    else:
        return
    for key, child in children:
        child_path = (*path, str(key))
        yield child_path
        yield from _descendants(child_path, child)


def _decision(path, kind, expected, actual, rules, service):
    severity, policy, reason = _classify(path, rules, service)
    # Array updates and changes of type are indivisible. A parent's rule cannot
    # authorize a replacement that would overwrite differently governed children.
    conflict = None
    for value in (expected, actual):
        for child in _descendants(path, value):
            child_severity, child_policy, _ = _classify(child, rules, service)
            severity = max((severity, child_severity), key=SEVERITIES.index)
            if child_policy != policy and conflict is None:
                conflict = f"{pointer(child)} uses {child_policy}"
    if conflict:
        reason = (f"Replacing this whole value crosses policy boundaries. The setting uses "
                  f"{policy} and {conflict}. Review the structure in the managed file.")
        policy = "Report only"
    return {"path": pointer(path), "kind": kind, "severity": severity,
            "policy": policy, "reason": reason,
            "expected": ABSENT if expected is _MISSING else encode(expected),
            "actual": ABSENT if actual is _MISSING else encode(actual)}


def decisions(expected, actual, rules, service):
    result = []
    for path, kind, before, after in compare(expected, actual):
        if kind == "Added":
            for leaf, value in _leaves(path, json.loads(after)):
                result.append(_decision(leaf, kind, _MISSING, value, rules, service))
        elif kind == "Missing":
            for leaf, value in _leaves(path, json.loads(before)):
                result.append(_decision(leaf, kind, value, _MISSING, rules, service))
        else:
            result.append(_decision(path, kind, json.loads(before), json.loads(after), rules, service))
    return result


def _lookup(document, path):
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return _MISSING
        document = document[key]
    return document


def apply_decisions(live, baseline, selected):
    """Build a copy containing just the selected changes from this scan."""
    proposed = deepcopy(live)
    for change in selected:
        if change["policy"] not in ("Approval required", "Auto-remediate"):
            raise ValueError("A report-only setting cannot be remediated.")
        path = _parts(change["path"])
        if not path:
            raise ValueError("Remediation must target a configuration setting.")
        expected = _lookup(baseline, path)
        actual = _lookup(live, path)
        if (change["expected"] != (ABSENT if expected is _MISSING else encode(expected)) or
                change["actual"] != (ABSENT if actual is _MISSING else encode(actual))):
            raise ValueError("This setting has changed. Run a new scan.")
        parent = proposed
        for key in path[:-1]:
            parent = parent.setdefault(key, {})
        if expected is _MISSING:
            del parent[path[-1]]
            # Remove only empty scaffolding introduced by the added settings.
            for depth in range(len(path) - 1, 0, -1):
                ancestor = path[:depth]
                if _lookup(proposed, ancestor) != {} or _lookup(baseline, ancestor) is not _MISSING:
                    break
                del _lookup(proposed, ancestor[:-1])[ancestor[-1]]
        else:
            parent[path[-1]] = deepcopy(expected)
    return proposed
