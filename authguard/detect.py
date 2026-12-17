"""Evaluator for a documented subset of Sigma rules.

Supported: `condition` naming ONE selection, whose value is a map of plain field names to
a scalar or a list of scalars (list = OR, fields = AND). Field modifiers (field|contains),
keyword lists, boolean conditions and correlations are reported as unsupported, never passed.
shortcut: own parser for the single-event subset; switch to pySigma when temporal/modifier support is needed.
"""
import hashlib
from pathlib import Path

import yaml


class Unsupported(Exception):
    pass


def compile_rule(rule: dict) -> dict:
    det = rule.get("detection")
    cond = det.get("condition") if isinstance(det, dict) else None
    sel = det.get(cond) if isinstance(cond, str) else None
    if not isinstance(sel, dict) or not sel:
        raise Unsupported(f"condition {cond!r} is not a single map selection")
    for field, value in sel.items():
        if "|" in field:
            raise Unsupported(f"field modifier in {field!r}")
        values = value if isinstance(value, list) else [value]
        if any(isinstance(x, (dict, list)) for x in values):
            raise Unsupported(f"nested value for {field!r}")
    return sel


def fires(selection: dict, event: dict) -> bool:
    return all(event.get(k) in (v if isinstance(v, list) else [v]) for k, v in selection.items())


def load_rules(rules_dir: str | Path) -> tuple[dict[str, dict], str]:
    """Return {rule_id: raw rule} and a combined sha256 of the rule files."""
    rules, h = {}, hashlib.sha256()
    for p in sorted(Path(rules_dir).glob("*.yml")):
        raw = p.read_bytes()
        h.update(raw)
        rule = yaml.safe_load(raw)
        rules[rule["id"]] = rule
    return rules, h.hexdigest()
