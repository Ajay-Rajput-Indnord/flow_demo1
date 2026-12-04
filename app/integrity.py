"""Tamper evidence: canonical hashing of tenant records and a hash-chained audit trail."""
import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:  # SQLite returns naive UTC
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _digest(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def tenant_hash(t) -> str:
    return _digest({"id": t.id, "name": t.name, "domain": t.domain, "region": t.region,
                    "logo": t.branding_logo_url, "color": t.branding_primary_color,
                    "created_at": iso(t.created_at), "created_by": t.created_by})


def entry_hash(a, prev_hash: str) -> str:
    return _digest({"prev": prev_hash, "occurred_at": iso(a.occurred_at), "actor": a.actor,
                    "action": a.action, "tenant_id": a.tenant_id, "detail": a.detail})
