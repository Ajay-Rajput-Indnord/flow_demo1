import json
import uuid

from sqlalchemy import Engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from datetime import datetime, timezone

from .integrity import GENESIS, entry_hash, tenant_hash
from .models import AuditEntry, Base, DirectoryEntry, Tenant
from .regions import Region, RegionRouter


class DomainTaken(Exception):
    pass


class TenantNotFound(Exception):
    pass


class TenantService:
    def __init__(self, router: RegionRouter, directory: Engine):
        self.router = router
        self.directory = directory
        Base.metadata.create_all(directory, tables=[DirectoryEntry.__table__])
        for r in Region:
            Base.metadata.create_all(router.engine(r), tables=[Tenant.__table__, AuditEntry.__table__])

    def create(self, *, actor: str, name: str, domain: str, region: Region,
               logo_url: str | None, primary_color: str | None) -> Tenant:
        tenant_id = str(uuid.uuid4())
        domain = domain.lower()
        # Reserve the domain globally first (routing index holds region only, no tenant data).
        try:
            with Session(self.directory) as s, s.begin():
                s.add(DirectoryEntry(tenant_id=tenant_id, domain=domain, region=region.value))
        except IntegrityError:
            raise DomainTaken(domain)
        try:
            with Session(self.router.engine(region)) as s, s.begin():  # one transaction: config + audit
                t = Tenant(id=tenant_id, name=name, domain=domain, region=region.value,
                           branding_logo_url=logo_url, branding_primary_color=primary_color,
                           created_by=actor, created_at=datetime.now(timezone.utc))
                t.record_hash = tenant_hash(t)
                s.add(t)
                a = AuditEntry(actor=actor, action="tenant.create", tenant_id=tenant_id,
                               occurred_at=datetime.now(timezone.utc), prev_hash=GENESIS,
                               detail=json.dumps({"name": name, "domain": domain, "region": region.value}))
                a.entry_hash = entry_hash(a, GENESIS)
                s.add(a)
            with Session(self.router.engine(region)) as s:
                return s.get(Tenant, tenant_id)
        except Exception:
            with Session(self.directory) as s, s.begin():
                s.delete(s.get(DirectoryEntry, tenant_id))
            raise

    def get(self, tenant_id: str) -> Tenant:
        with Session(self.directory) as s:
            entry = s.get(DirectoryEntry, tenant_id)
        if entry is None:
            raise TenantNotFound(tenant_id)
        with Session(self.router.engine(Region(entry.region))) as s:
            t = s.get(Tenant, tenant_id)
        if t is None:
            raise TenantNotFound(tenant_id)
        return t

    def audit(self, tenant_id: str) -> list[AuditEntry]:
        t = self.get(tenant_id)
        with Session(self.router.engine(Region(t.region))) as s:
            return list(s.scalars(select(AuditEntry).where(AuditEntry.tenant_id == tenant_id)
                                  .order_by(AuditEntry.id)))

    def list(self) -> list[Tenant]:
        out: list[Tenant] = []
        for r in Region:
            with Session(self.router.engine(r)) as s:
                out += s.scalars(select(Tenant).order_by(Tenant.created_at))
        return out

    def verify(self, tenant_id: str) -> dict:
        """Recompute the record hash and audit chain; report anything altered, removed or reordered."""
        t = self.get(tenant_id)
        problems = []
        if tenant_hash(t) != t.record_hash:
            problems.append("tenant record altered")
        prev = GENESIS
        entries = self.audit(tenant_id)
        if not entries:
            problems.append("audit trail missing")
        for a in entries:
            if a.prev_hash != prev or entry_hash(a, prev) != a.entry_hash:
                problems.append(f"audit entry {a.id} altered or out of sequence")
            prev = a.entry_hash
        return {"intact": not problems, "problems": problems}
