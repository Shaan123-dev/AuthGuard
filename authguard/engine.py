"""Test generation, bounded execution, evidence correlation and three-layer diagnosis."""
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx

from . import detect
from .policy import Config


def generate_cases(cfg: Config) -> list[dict]:
    """Every rule x resource x actor, with the expected decision taken from the policy only."""
    cases = []
    for rule in cfg.policies:
        for res in rule.resources:
            for name, actor in cfg.actors.items():
                allowed = actor.role in rule.allow or ("owner" in rule.allow and res.owner == name)
                cases.append({"rule": rule, "path": res.path, "actor": name,
                              "expected": "allow" if allowed else "deny"})
    return cases


def read_events(path: str, request_id: str) -> list[dict] | None:
    """Events for one request; None when the log itself is unavailable."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    out = []
    for line in lines:
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue  # malformed evidence is ignored, not trusted
        if isinstance(ev, dict) and ev.get("request_id") == request_id:
            out.append(ev)
    return out


def collect(path: str, request_id: str, window_s: float) -> list[dict] | None:
    deadline = time.monotonic() + window_s
    while True:
        evs = read_events(path, request_id)
        if evs or evs is None or time.monotonic() >= deadline:
            return evs
        time.sleep(0.1)


def decision(status: int) -> str:
    if 200 <= status < 300:
        return "allow"
    return "deny" if status in (401, 403, 404) else "unknown"


def diagnose(case: dict, actual: str, events: list[dict] | None, rules: dict) -> dict:
    rule = case["rule"]
    reasons = []

    # Layer 1: authorization
    if actual == "unknown":
        authz = "inconclusive"
        reasons.append("AUTHZ_UNEXPECTED_STATUS")
    elif actual == case["expected"]:
        authz = "pass"
    else:
        authz = "fail"
        reasons.append(f"AUTHZ_EXPECTED_{case['expected'].upper()}_GOT_{actual.upper()}")

    # Layer 2: required logging (obligation follows the observed denial)
    req = rule.deny_log if actual == "deny" else None
    event = None
    if req is None:
        log = "n/a"
    elif events is None:
        log = "inconclusive"
        reasons.append("LOG_SOURCE_UNAVAILABLE")
    else:
        event = next((e for e in events if e.get("event_type") == req.event_type), None)
        missing = [f for f in req.required_fields if event is not None and event.get(f) in (None, "")]
        if event is None:
            log = "fail"
            reasons.append(f"LOG_MISSING_{req.event_type}")
        elif missing:
            log = "fail"
            reasons.append("LOG_MISSING_FIELDS:" + ",".join(missing))
        else:
            log = "pass"

    # Layer 3: detection
    alert_id = rule.deny_alert if actual == "deny" else None
    evs = events or []
    if alert_id:
        try:
            sel = detect.compile_rule(rules[alert_id])
        except (KeyError, detect.Unsupported) as e:
            detection = "unsupported"
            reasons.append(f"RULE_UNSUPPORTED:{alert_id}:{e}")
        else:
            if any(detect.fires(sel, e) for e in evs):
                detection = "pass"
            elif log != "pass":
                # No valid event, so a silent rule does not prove the rule is broken.
                detection = "inconclusive"
                reasons.append("DETECT_NO_VALID_EVENT")
            else:
                detection = "fail"
                reasons.append(f"DETECT_RULE_DID_NOT_FIRE:{alert_id}")
    else:
        fired = []
        for rid, r in rules.items():
            try:
                if any(detect.fires(detect.compile_rule(r), e) for e in evs):
                    fired.append(rid)
            except detect.Unsupported:
                pass
        detection = "fail" if fired else "pass"
        if fired:
            reasons.append("DETECT_FALSE_POSITIVE:" + ",".join(fired))

    layers = {"authorization": authz, "logging": log, "detection": detection}
    fails = [k for k, v in layers.items() if v == "fail"]
    if len(fails) > 1:
        verdict = "combined_failure"
    elif fails:
        verdict = f"{fails[0]}_failure"
    elif "unsupported" in layers.values():
        verdict = "unsupported"
    elif "inconclusive" in layers.values():
        verdict = "inconclusive"
    else:
        verdict = "pass"
    return {"layers": layers, "verdict": verdict, "reasons": reasons, "evidence_event": event}


def run(cfg: Config, client: httpx.Client, policy_sha256: str) -> dict:
    rules, rules_sha256 = detect.load_rules(cfg.rules_dir)
    cases = generate_cases(cfg)
    if len(cases) > cfg.max_requests:
        raise ValueError(f"{len(cases)} cases exceed max_requests={cfg.max_requests}")

    run_id = uuid.uuid4().hex[:12]
    started = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()
    results = []
    for i, case in enumerate(cases, 1):
        rid = f"{run_id}-{i:04d}"
        token = cfg.actors[case["actor"]].token
        resp = client.request(case["rule"].method, case["path"],
                              headers={"Authorization": f"Bearer {token}", "X-Request-ID": rid})
        actual = decision(resp.status_code)
        window = cfg.collection_window_s if actual == "deny" and case["rule"].deny_log else 0
        events = collect(cfg.events_file, rid, window)
        results.append({
            "test_id": f"{case['rule'].id}:{case['path']}:{case['actor']}",
            "policy_id": case["rule"].id,
            "request_id": rid,
            "actor": case["actor"],
            "method": case["rule"].method,
            "path": case["path"],
            "expected": case["expected"],
            "actual": actual,
            "status_code": resp.status_code,
            **diagnose(case, actual, events, rules),
        })

    summary: dict[str, int] = {}
    for r in results:
        summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
    return {
        "run_id": run_id,
        "started_at": started,
        "duration_s": round(time.perf_counter() - t0, 3),
        "target": cfg.target,
        "policy_sha256": policy_sha256,
        "rules_sha256": rules_sha256,
        "summary": summary,
        "results": results,
    }
