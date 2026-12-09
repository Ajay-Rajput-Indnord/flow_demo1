from datetime import datetime, timezone

from sqlalchemy import DDL, DateTime, Integer, String, Text, UniqueConstraint, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    """Tenant configuration. Lives only in the database of its own data region."""
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    domain: Mapped[str] = mapped_column(String(253), unique=True)
    region: Mapped[str] = mapped_column(String(2))
    branding_logo_url: Mapped[str | None] = mapped_column(String(2048))
    branding_primary_color: Mapped[str | None] = mapped_column(String(7))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[str] = mapped_column(String(100))
    record_hash: Mapped[str] = mapped_column(String(64))  # detects later alteration of the row


class AuditEntry(Base):
    """Append-only, server-timestamped audit trail (stored in the tenant's region)."""
    __tablename__ = "audit_trail"
    __table_args__ = (UniqueConstraint("tenant_id", "prev_hash"),)  # one successor per entry: no forked chains
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(50))
    tenant_id: Mapped[str] = mapped_column(String(36))
    detail: Mapped[str] = mapped_column(Text)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))


class IdpConfig(Base):
    """Tenant identity-provider configuration. Append-only: a change adds a version, newest wins."""
    __tablename__ = "idp_configs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(36), index=True)
    protocol: Mapped[str] = mapped_column(String(10))  # oidc (saml is not yet supported)
    issuer: Mapped[str] = mapped_column(String(500))
    audience: Mapped[str] = mapped_column(String(500))  # OIDC client id
    public_key_pem: Mapped[str] = mapped_column(Text)  # IdP signing key used to verify ID tokens
    algorithm: Mapped[str] = mapped_column(String(10))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(100))
    record_hash: Mapped[str] = mapped_column(String(64))


class User(Base):
    """A platform user. The ID is system-generated and never changes; the IdP subject link is fixed
    at creation. Rows are never updated or deleted: removal is a UserTombstone, so IDs and links
    can never be reused."""
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant_id", "idp_subject"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), index=True)
    idp_subject: Mapped[str] = mapped_column(String(255))
    display_name: Mapped[str] = mapped_column(String(200))
    roles: Mapped[str] = mapped_column(Text)  # JSON list, sorted
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(100))
    record_hash: Mapped[str] = mapped_column(String(64))


class UserTombstone(Base):
    """Marks a user as removed; the user row (and so the ID and IdP link) is retained."""
    __tablename__ = "user_tombstones"
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), index=True)
    removed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    removed_by: Mapped[str] = mapped_column(String(100))


class UnblindedFlag(Base):
    """Marks a trial, document type or field as unblinded and names the roles allowed to see it."""
    __tablename__ = "unblinded_flags"
    __table_args__ = (UniqueConstraint("tenant_id", "target_type", "target_ref"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), index=True)
    target_type: Mapped[str] = mapped_column(String(20))  # trial | document_type | field
    target_ref: Mapped[str] = mapped_column(String(200))
    unblinded_roles: Mapped[str] = mapped_column(Text)  # JSON list, sorted
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(100))
    signer_name: Mapped[str] = mapped_column(String(200))  # printed name of the person who flagged
    signer_meaning: Mapped[str] = mapped_column(String(50))  # what the flagging act means
    record_hash: Mapped[str] = mapped_column(String(64))


class SigningCredential(Base):
    """One credential per user per tenant; user ID is unique, never reassigned, and the row is immutable."""
    __tablename__ = "signing_credentials"
    __table_args__ = (UniqueConstraint("tenant_id", "user_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(36))
    user_id: Mapped[str] = mapped_column(String(100))
    salt: Mapped[str] = mapped_column(String(64))
    password_hash: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SigningLockout(Base):
    """Failed-attempt counter and lockout, kept apart so the credential row can stay immutable."""
    __tablename__ = "signing_lockouts"
    __table_args__ = (UniqueConstraint("tenant_id", "user_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(36))
    user_id: Mapped[str] = mapped_column(String(100))
    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DirectoryEntry(Base):
    """Global routing index: tenant id/domain -> region only. No tenant data."""
    __tablename__ = "tenant_directory"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), unique=True)
    region: Mapped[str] = mapped_column(String(2))


def _guard(table: str, ops: str) -> list[DDL]:
    """Database-level refusal of the given operations, so the app (or anyone with SQL access
    short of dropping triggers) cannot rewrite history."""
    msg = f"{table} is append-only"
    sqlite = [DDL(f"CREATE TRIGGER IF NOT EXISTS {table}_no_{op.lower()} BEFORE {op} ON {table} "
                  f"BEGIN SELECT RAISE(ABORT, '{msg}'); END").execute_if(dialect="sqlite") for op in ops.split()]
    pg = [DDL(f"CREATE OR REPLACE FUNCTION {table}_guard() RETURNS trigger AS $$ BEGIN "
              f"RAISE EXCEPTION '{msg}'; END $$ LANGUAGE plpgsql").execute_if(dialect="postgresql"),
          DDL(f"CREATE TRIGGER {table}_guard BEFORE {' OR '.join(ops.split())} ON {table} "
              f"FOR EACH ROW EXECUTE FUNCTION {table}_guard()").execute_if(dialect="postgresql")]
    return sqlite + pg


for _d in _guard("audit_trail", "UPDATE DELETE"):
    event.listen(AuditEntry.__table__, "after_create", _d)
for _d in _guard("tenants", "UPDATE DELETE"):
    event.listen(Tenant.__table__, "after_create", _d)
for _d in _guard("unblinded_flags", "UPDATE DELETE"):
    event.listen(UnblindedFlag.__table__, "after_create", _d)
for _d in _guard("signing_credentials", "UPDATE DELETE"):
    event.listen(SigningCredential.__table__, "after_create", _d)
for _t in (IdpConfig, User, UserTombstone):
    for _d in _guard(_t.__tablename__, "UPDATE DELETE"):
        event.listen(_t.__table__, "after_create", _d)
