"""Deliberately configurable demonstration REST API (the lab target).

Faults are toggled with LAB_FAULTS (comma-separated), read on every request:
  bola              - skip invoice ownership check (broken object-level authorization)
  bfla              - skip admin role check (broken function-level authorization)
  no_deny_log       - do not emit authz_denied events (missing required log)
  log_missing_actor - drop the 'actor' field from events (incomplete log)

Structured JSON events go to LAB_EVENTS_FILE (default logs/events.jsonl), one per line,
carrying the caller's X-Request-ID so AuthGuard can correlate request -> event.
"""
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Invoice, User, engine, init_db

app = FastAPI(title="AuthGuard Lab API", version="0.1.0")
init_db()


def faults() -> set[str]:
    return {f.strip() for f in os.getenv("LAB_FAULTS", "").split(",") if f.strip()}


def events_file() -> Path:
    return Path(os.getenv("LAB_EVENTS_FILE", "logs/events.jsonl"))


# Create the log up front so "file missing" means collection is broken, not "no events yet".
events_file().parent.mkdir(parents=True, exist_ok=True)
events_file().touch()


def emit(event: dict) -> None:
    f = faults()
    if "no_deny_log" in f and event["event_type"] == "authz_denied":
        return
    if "log_missing_actor" in f:
        event.pop("actor", None)
    with events_file().open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


def deny(request: Request, actor: str | None, status: int, event_type: str = "authz_denied"):
    emit({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "request_id": request.state.request_id,
        "actor": actor,
        "action": request.method,
        "resource": request.url.path,
        "status": status,
    })
    raise HTTPException(status_code=status)


@app.middleware("http")
async def request_id(request: Request, call_next):
    rid = (request.headers.get("x-request-id") or str(uuid.uuid4()))[:128]
    request.state.request_id = rid
    response = await call_next(request)
    response.headers["x-request-id"] = rid
    return response


def current_user(request: Request, authorization: str | None = Header(None)) -> User:
    token = (authorization or "").removeprefix("Bearer ").strip()
    with Session(engine) as s:
        user = s.scalar(select(User).where(User.token == token)) if token else None
    if user is None:
        deny(request, None, 401, "authn_failed")
    return user


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, request: Request, user: User = Depends(current_user)):
    with Session(engine) as s:
        inv = s.get(Invoice, invoice_id)
    if inv is None:
        raise HTTPException(404)
    if inv.owner != user.username and user.role != "admin" and "bola" not in faults():
        deny(request, user.username, 403)
    return {"id": inv.id, "owner": inv.owner, "amount": inv.amount}


@app.get("/admin/users")
def list_users(request: Request, user: User = Depends(current_user)):
    if user.role != "admin" and "bfla" not in faults():
        deny(request, user.username, 403)
    with Session(engine) as s:
        return [{"username": u.username, "role": u.role} for u in s.scalars(select(User))]
