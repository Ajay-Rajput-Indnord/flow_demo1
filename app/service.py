import json
import uuid

from sqlalchemy import Engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from datetime import datetime, timedelta, timezone

from . import credentials
from .integrity import GENESIS, entry_hash, flag_hash, iso, tenant_hash
from .models import (AuditEntry, Base, DirectoryEntry, Role, SigningCredential, SigningLockout, SsoConfig, Tenant,
                     UnblindedFlag, User, UserTombstone)
from .roles import DEFAULT_ROLES
from .regions import Region, RegionRouter


class DomainTaken(Exception):
    pass


class TenantNotFound(Exception):
    pass


class FlagExists(Exception):
    pass


class CredentialExists(Exception):
    pass


class RoleNotFound(Exception):
    pass


class UserExists(Exception):
    pass


class UserNotFound(Exception):
    pass


class UserAlreadyRemoved(Exception):
    pass


class SsoNotConfigured(Exception):
    pass


class SignatureRejected(Exception):
    def __init__(self, locked: bool = False):
        self.locked = locked


def _append_audit(s: Session, tenant_id: str, actor: str, action: str, detail: dict) -> None:
    """Append to the tenant's hash chain inside the caller's transaction."""
    last = s.scalars(select(AuditEntry).where(AuditEntry.tenant_id == tenant_id)
                     .order_by(AuditEntry.id.desc()).limit(1)).first()
    prev = last.entry_hash if last else GENESIS
    a = AuditEntry(actor=actor, action=action, tenant_id=tenant_id, occurred_at=datetime.now(timezone.utc),
                   prev_hash=prev, detail=json.dumps(detail))
    a.entry_hash = entry_hash(a, prev)
    s.add(a)


class TenantService:
    def __init__(self, router: RegionRouter, directory: Engine):
        self.router = router
        self.directory = directory
        Base.metadata.create_all(directory, tables=[DirectoryEntry.__table__])
        for r in Region:
            Base.metadata.create_all(router.engine(r), tables=[Tenant.__table__, AuditEntry.__table__,
                                                         UnblindedFlag.__table__, SigningCredential.__table__,
                                                         SigningLockout.__table__, Role.__table__,
                                                         SsoConfig.__table__, User.__table__,
                                                         UserTombstone.__table__])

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
                for role, perms in DEFAULT_ROLES.items():  # default roles, same transaction as the tenant
                    s.add(Role(tenant_id=tenant_id, name=role, version=1, permissions=json.dumps(sorted(perms)),
                               created_at=datetime.now(timezone.utc), created_by=actor))
                _append_audit(s, tenant_id, actor, "roles.defaults", {"roles": sorted(DEFAULT_ROLES)})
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

    def list_tenants(self) -> list[Tenant]:
        out: list[Tenant] = []
        for r in Region:
            with Session(self.router.engine(r)) as s:
                out += s.scalars(select(Tenant).order_by(Tenant.created_at))
        return out

    def verify(self, tenant_id: str) -> dict:
        """Recompute the record hash and audit chain; report anything altered, removed or reordered."""
        t = self.get(tenant_id)
        problems = []
        for f in self.list_flags(tenant_id):
            if flag_hash(f) != f.record_hash:
                problems.append(f"unblinded flag {f.id} altered")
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

    def flag_unblinded(self, tenant_id: str, actor: str, target_type: str, target_ref: str,
                       roles: list[str], signer_name: str, meaning: str) -> UnblindedFlag:
        """Store the flag and its time-stamped audit entry in one transaction, in the tenant's region."""
        t = self.get(tenant_id)
        try:
            with Session(self.router.engine(Region(t.region)), expire_on_commit=False) as s, s.begin():
                f = UnblindedFlag(id=str(uuid.uuid4()), tenant_id=tenant_id, target_type=target_type,
                                  target_ref=target_ref, unblinded_roles=json.dumps(sorted(set(roles))),
                                  created_at=datetime.now(timezone.utc), created_by=actor,
                                  signer_name=signer_name, signer_meaning=meaning)
                f.record_hash = flag_hash(f)
                s.add(f)
                _append_audit(s, tenant_id, actor, "unblinded.flag",
                              {"flag_id": f.id, "target_type": target_type, "target_ref": target_ref,
                               "unblinded_roles": json.loads(f.unblinded_roles),
                               "signer_name": signer_name, "meaning": meaning})
                return f
        except IntegrityError:
            raise FlagExists(f"{target_type}:{target_ref}")

    def list_flags(self, tenant_id: str) -> list[UnblindedFlag]:
        t = self.get(tenant_id)
        with Session(self.router.engine(Region(t.region))) as s:
            return list(s.scalars(select(UnblindedFlag).where(UnblindedFlag.tenant_id == tenant_id)
                                  .order_by(UnblindedFlag.created_at)))

    # --- signing credentials ---------------------------------------------------------------------

    def enrol_credential(self, tenant_id: str, user_id: str, password: str) -> None:
        salt, h = credentials.hash_password(password)
        try:
            with Session(self.router.engine(Region(self.get(tenant_id).region))) as s, s.begin():
                s.add(SigningCredential(tenant_id=tenant_id, user_id=user_id, salt=salt, password_hash=h,
                                        created_at=datetime.now(timezone.utc)))
                _append_audit(s, tenant_id, user_id, "credential.enrol", {"user_id": user_id})
        except IntegrityError:
            raise CredentialExists(user_id)

    def verify_signature(self, tenant_id: str, signer_id: str, user_id: str, password: str) -> None:
        """Check the user ID and password re-entered for THIS signing. Failures are audited, counted and
        lock the account after MAX_FAILURES. Raises SignatureRejected; returns None on success."""
        now = datetime.now(timezone.utc)
        reject: SignatureRejected | None = None
        with Session(self.router.engine(Region(self.get(tenant_id).region))) as s, s.begin():
            if user_id != signer_id:
                _append_audit(s, tenant_id, signer_id, "signature.failed",
                              {"reason": "signer is not the authenticated user", "claimed_user_id": user_id})
                reject = SignatureRejected()
            else:
                lock = s.scalars(select(SigningLockout).where(SigningLockout.tenant_id == tenant_id,
                                                              SigningLockout.user_id == user_id)).first()
                if lock is None:
                    lock = SigningLockout(tenant_id=tenant_id, user_id=user_id, failed_count=0)
                    s.add(lock)
                locked_until = lock.locked_until
                if locked_until is not None and locked_until.tzinfo is None:
                    locked_until = locked_until.replace(tzinfo=timezone.utc)
                cred = s.scalars(select(SigningCredential).where(SigningCredential.tenant_id == tenant_id,
                                                                 SigningCredential.user_id == user_id)).first()
                if locked_until is not None and locked_until > now:
                    credentials.burn_time(password)
                    _append_audit(s, tenant_id, user_id, "signature.failed", {"reason": "account locked"})
                    reject = SignatureRejected(locked=True)
                elif cred is None or not credentials.check_password(password, cred.salt, cred.password_hash):
                    if cred is None:
                        credentials.burn_time(password)
                    lock.failed_count += 1
                    detail = {"reason": "invalid credentials", "failed_count": lock.failed_count}
                    if lock.failed_count >= credentials.MAX_FAILURES:
                        lock.locked_until = now + timedelta(seconds=credentials.LOCKOUT_SECONDS)
                        lock.failed_count = 0
                        detail["locked_until"] = iso(lock.locked_until)
                    _append_audit(s, tenant_id, user_id, "signature.failed", detail)
                    reject = SignatureRejected(locked="locked_until" in detail)
                else:
                    lock.failed_count, lock.locked_until = 0, None
        if reject:  # raised after the transaction commits so the failure record persists
            raise reject

    # --- roles -----------------------------------------------------------------------------------

    def _engine(self, tenant_id: str) -> Engine:
        return self.router.engine(Region(self.get(tenant_id).region))

    @staticmethod
    def _current_roles(s: Session, tenant_id: str) -> dict[str, Role]:
        out: dict[str, Role] = {}
        for r in s.scalars(select(Role).where(Role.tenant_id == tenant_id).order_by(Role.version)):
            out[r.name] = r  # later versions overwrite earlier ones
        return out

    def list_roles(self, tenant_id: str) -> list[Role]:
        with Session(self._engine(tenant_id)) as s:
            return sorted(self._current_roles(s, tenant_id).values(), key=lambda r: r.name)

    def update_role(self, tenant_id: str, actor: str, name: str, permissions: list[str]) -> Role:
        """Append a new version of an existing role, with its audit entry, in one transaction."""
        perms = sorted(set(permissions))
        try:
            with Session(self._engine(tenant_id), expire_on_commit=False) as s, s.begin():
                cur = self._current_roles(s, tenant_id).get(name)
                if cur is None:
                    raise RoleNotFound(name)
                new = Role(tenant_id=tenant_id, name=name, version=cur.version + 1,
                           permissions=json.dumps(perms), created_at=datetime.now(timezone.utc), created_by=actor)
                s.add(new)
                _append_audit(s, tenant_id, actor, "role.update",
                              {"role": name, "version": new.version, "old": json.loads(cur.permissions),
                               "new": perms})
                return new
        except IntegrityError:  # concurrent update took the same version
            raise RoleNotFound(name)

    # --- SSO -------------------------------------------------------------------------------------

    def configure_sso(self, tenant_id: str, actor: str, protocol: str, issuer: str, sso_url: str,
                      client_id: str | None) -> SsoConfig:
        with Session(self._engine(tenant_id), expire_on_commit=False) as s, s.begin():
            last = s.scalars(select(SsoConfig).where(SsoConfig.tenant_id == tenant_id)
                             .order_by(SsoConfig.version.desc()).limit(1)).first()
            c = SsoConfig(tenant_id=tenant_id, version=(last.version + 1) if last else 1, protocol=protocol,
                          issuer=issuer, sso_url=sso_url, client_id=client_id,
                          created_at=datetime.now(timezone.utc), created_by=actor)
            s.add(c)
            _append_audit(s, tenant_id, actor, "sso.configure",
                          {"version": c.version, "protocol": protocol, "issuer": issuer, "mfa_required": True})
            return c

    def get_sso(self, tenant_id: str) -> SsoConfig:
        with Session(self._engine(tenant_id)) as s:
            c = s.scalars(select(SsoConfig).where(SsoConfig.tenant_id == tenant_id)
                          .order_by(SsoConfig.version.desc()).limit(1)).first()
        if c is None:
            raise SsoNotConfigured(tenant_id)
        return c

    # --- users -----------------------------------------------------------------------------------

    def create_user(self, tenant_id: str, actor: str, idp_subject: str) -> User:
        """The platform generates the user ID. A subject already linked, including to a removed user,
        is refused (the unique constraint also covers concurrent creates)."""
        try:
            with Session(self._engine(tenant_id), expire_on_commit=False) as s, s.begin():
                u = User(id=str(uuid.uuid4()), tenant_id=tenant_id, idp_subject=idp_subject,
                         created_at=datetime.now(timezone.utc), created_by=actor)
                s.add(u)
                _append_audit(s, tenant_id, actor, "user.create", {"user_id": u.id, "idp_subject": idp_subject})
                return u
        except IntegrityError:
            raise UserExists(idp_subject)

    def list_users(self, tenant_id: str) -> list[tuple[User, UserTombstone | None]]:
        with Session(self._engine(tenant_id)) as s:
            tombs = {t.user_id: t for t in s.scalars(select(UserTombstone)
                                                     .where(UserTombstone.tenant_id == tenant_id))}
            return [(u, tombs.get(u.id)) for u in s.scalars(select(User).where(User.tenant_id == tenant_id)
                                                           .order_by(User.created_at, User.id))]

    def remove_user(self, tenant_id: str, actor: str, user_id: str) -> None:
        try:
            with Session(self._engine(tenant_id)) as s, s.begin():
                u = s.get(User, user_id)
                if u is None or u.tenant_id != tenant_id:
                    raise UserNotFound(user_id)
                s.add(UserTombstone(user_id=user_id, tenant_id=tenant_id, removed_by=actor,
                                    removed_at=datetime.now(timezone.utc)))
                s.flush()
                _append_audit(s, tenant_id, actor, "user.remove", {"user_id": user_id})
        except IntegrityError:
            raise UserAlreadyRemoved(user_id)
