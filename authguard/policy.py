"""Independent security policy (the test oracle) and its strict loader.

The policy is authored separately from the lab API, so AuthGuard never judges the API
by the API's own code. Loading fails closed: unknown keys, non-loopback targets and
absolute/odd paths are rejected before any request is sent.
"""
import hashlib
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, field_validator

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Actor(Strict):
    role: str
    token: str  # dummy lab token; never written to reports


class Resource(Strict):
    path: str
    owner: str | None = None

    @field_validator("path")
    @classmethod
    def relative_path_only(cls, v: str) -> str:
        # A policy must never redirect requests to another host.
        if not v.startswith("/") or v.startswith("//") or "://" in v or "\\" in v:
            raise ValueError(f"path must be a plain absolute path on the target: {v!r}")
        return v


class LogRequirement(Strict):
    event_type: str
    required_fields: list[str]


class Rule(Strict):
    id: str
    method: str
    resources: list[Resource]
    allow: list[str]  # role names, plus "owner" for object ownership
    deny_log: LogRequirement | None = None  # event the API must emit when it denies
    deny_alert: str | None = None  # detection rule id that must fire on that event


class Config(Strict):
    target: str
    events_file: str
    rules_dir: str
    collection_window_s: float = 2.0
    timeout_s: float = 5.0
    max_requests: int = 200
    actors: dict[str, Actor]
    policies: list[Rule]

    @field_validator("target")
    @classmethod
    def loopback_only(cls, v: str) -> str:
        u = urlsplit(v)
        if u.scheme not in ("http", "https") or u.hostname not in ALLOWED_HOSTS or u.path not in ("", "/"):
            raise ValueError(f"target {v!r} is out of scope: only loopback lab APIs are allowed")
        return v


def load(path: str | Path) -> tuple[Config, str]:
    """Return the validated config and the sha256 of the file, for run manifests."""
    raw = Path(path).read_bytes()
    return Config.model_validate(yaml.safe_load(raw)), hashlib.sha256(raw).hexdigest()
