"""End-to-end and negative tests: lab API + AuthGuard, with labelled faults."""
import os
import tempfile

os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mkdtemp()}/lab.db"  # before lab import

import pytest
import yaml
from fastapi.testclient import TestClient
from pydantic import ValidationError

from authguard import policy
from authguard.engine import run
from lab_api.main import app

POLICY = "config/policy.yaml"


@pytest.fixture
def setup(tmp_path, monkeypatch):
    events = tmp_path / "events.jsonl"
    events.touch()
    monkeypatch.setenv("LAB_EVENTS_FILE", str(events))
    cfg, sha = policy.load(POLICY)
    cfg = cfg.model_copy(update={"events_file": str(events), "collection_window_s": 0.2})

    def go(faults="", **overrides):
        monkeypatch.setenv("LAB_FAULTS", faults)
        c = cfg.model_copy(update=overrides)
        report = run(c, TestClient(app, base_url=c.target), sha)
        return {r["test_id"]: r for r in report["results"]}, report

    return go


def test_clean_lab_all_pass(setup):
    results, report = setup()
    assert report["summary"] == {"pass": len(results)}, [r["reasons"] for r in results.values()]
    assert all(r["request_id"].startswith(report["run_id"]) for r in results.values())


def test_bola_is_authorization_failure(setup):
    results, _ = setup("bola")
    r = results["P-INV-READ:/invoices/1:bob"]
    assert r["verdict"] == "authorization_failure"
    assert results["P-ADMIN-USERS:/admin/users:bob"]["verdict"] == "pass"


def test_bfla_is_authorization_failure(setup):
    results, _ = setup("bfla")
    assert results["P-ADMIN-USERS:/admin/users:alice"]["verdict"] == "authorization_failure"


def test_missing_log_is_log_failure_and_detection_inconclusive(setup):
    r = setup("no_deny_log")[0]["P-INV-READ:/invoices/2:alice"]
    assert r["verdict"] == "logging_failure"
    assert r["layers"]["detection"] == "inconclusive"


def test_incomplete_log_fields(setup):
    r = setup("log_missing_actor")[0]["P-INV-READ:/invoices/2:alice"]
    assert r["verdict"] == "logging_failure"
    assert "LOG_MISSING_FIELDS:actor" in r["reasons"]


def test_combined_bola_and_bfla_stay_localised(setup):
    results, _ = setup("bola,bfla")
    assert results["P-INV-READ:/invoices/1:bob"]["verdict"] == "authorization_failure"
    assert results["P-ADMIN-USERS:/admin/users:bob"]["verdict"] == "authorization_failure"


def test_broken_rule_is_detection_failure(setup, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text(yaml.safe_dump({"id": "R-001", "detection": {
        "selection": {"event_type": "wrong_name"}, "condition": "selection"}}))
    r = setup(rules_dir=str(rules))[0]["P-INV-READ:/invoices/2:alice"]
    assert r["verdict"] == "detection_failure"


def test_unsupported_rule_is_never_a_pass(setup, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text(yaml.safe_dump({"id": "R-001", "detection": {
        "selection": {"event_type|contains": "denied"}, "condition": "selection"}}))
    r = setup(rules_dir=str(rules))[0]["P-INV-READ:/invoices/2:alice"]
    assert r["verdict"] == "unsupported"


def test_unavailable_log_source_is_inconclusive(setup, tmp_path):
    r = setup(events_file=str(tmp_path / "nope.jsonl"))[0]["P-INV-READ:/invoices/2:alice"]
    assert r["verdict"] == "inconclusive"


@pytest.mark.parametrize("target", ["http://example.com", "http://10.0.0.5:8000", "ftp://127.0.0.1",
                                    "http://127.0.0.1.evil.com", "http://127.0.0.1:8000/x"])
def test_out_of_scope_targets_rejected(target):
    raw = yaml.safe_load(open(POLICY))
    raw["target"] = target
    with pytest.raises(ValidationError):
        policy.Config.model_validate(raw)


@pytest.mark.parametrize("path", ["http://evil.com/x", "//evil.com/x", "invoices/1"])
def test_policy_paths_cannot_redirect(path):
    raw = yaml.safe_load(open(POLICY))
    raw["policies"][0]["resources"][0]["path"] = path
    with pytest.raises(ValidationError):
        policy.Config.model_validate(raw)


def test_tokens_not_in_report(setup):
    _, report = setup()
    assert "-token" not in str(report)
