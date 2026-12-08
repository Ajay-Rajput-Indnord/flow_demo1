import json
import os
import re
from datetime import datetime
from typing import Annotated, Literal

from fastapi.responses import PlainTextResponse
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .auth import AuthError, Principal, source_allowed, verify_token
from .integrity import iso
from .credentials import MIN_LENGTH
from .regions import Region, RegionRouter
from .service import (CredentialExists, DomainTaken, FlagExists, RoleNotFound, SignatureRejected, SsoNotConfigured,
                      TenantNotFound, TenantService, UserAlreadyRemoved, UserExists, UserNotFound)

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


class Branding(BaseModel):
    logo_url: str | None = Field(default=None, max_length=2048)
    primary_color: str | None = Field(default=None, pattern=r"^#[0-9a-fA-F]{6}$")


class TenantCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    domain: str
    region: Region
    branding: Branding = Branding()

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, v: str) -> str:
        v = v.lower()
        if not DOMAIN_RE.match(v):
            raise ValueError("invalid domain")
        return v


class TenantOut(BaseModel):
    id: str
    name: str
    domain: str
    region: Region
    branding: Branding
    created_at: datetime
    created_by: str


class SigningInput(BaseModel):
    """Both identification components, re-entered for this signing."""
    user_id: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)


class CredentialEnrol(BaseModel):
    password: str = Field(min_length=MIN_LENGTH, max_length=256)


class UnblindedFlagCreate(BaseModel):
    signature: SigningInput
    target_type: Literal["trial", "document_type", "field"]
    target_ref: str = Field(min_length=1, max_length=200)
    meaning: Literal["authorised", "reviewed", "approved"] = "authorised"
    unblinded_roles: list[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{1,49}$")]] = Field(min_length=1, max_length=50)


class UnblindedFlagOut(BaseModel):
    id: str
    target_type: str
    target_ref: str
    unblinded_roles: list[str]
    created_at: datetime
    created_by: str
    signer_name: str
    signer_meaning: str


def flag_out(f) -> UnblindedFlagOut:
    return UnblindedFlagOut(id=f.id, target_type=f.target_type, target_ref=f.target_ref,
                            unblinded_roles=json.loads(f.unblinded_roles), created_at=f.created_at,
                            created_by=f.created_by, signer_name=f.signer_name,
                            signer_meaning=f.signer_meaning)


class RoleOut(BaseModel):
    name: str
    version: int
    permissions: list[str]


class RoleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    permissions: list[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.]{1,59}$")]] = Field(min_length=1, max_length=100)


class SsoIn(BaseModel):
    """IdP settings. MFA is always required and is not a setting (extra fields are refused)."""
    model_config = ConfigDict(extra="forbid")
    protocol: Literal["saml", "oidc"]
    issuer: str = Field(min_length=1, max_length=2048)
    sso_url: str = Field(max_length=2048, pattern=r"^https://[^\s]+$")
    client_id: str | None = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def oidc_needs_client(self):
        if self.protocol == "oidc" and not self.client_id:
            raise ValueError("client_id is required for oidc")
        return self


class SsoOut(BaseModel):
    version: int
    protocol: str
    issuer: str
    sso_url: str
    client_id: str | None
    mfa_required: bool = True


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")  # the platform user ID is never caller-supplied
    idp_subject: str = Field(min_length=1, max_length=255)


class UserOut(BaseModel):
    user_id: str
    idp_subject: str
    status: Literal["active", "removed"]
    created_at: datetime


class AuditOut(BaseModel):
    occurred_at: datetime
    actor: str
    action: str
    detail: str


def to_out(t) -> TenantOut:
    return TenantOut(id=t.id, name=t.name, domain=t.domain, region=Region(t.region),
                     branding=Branding(logo_url=t.branding_logo_url, primary_color=t.branding_primary_color),
                     created_at=t.created_at, created_by=t.created_by)


def create_app(service: TenantService | None = None, *, auth_secret: bytes | None = None,
               allowed_networks: list[str] | None = None) -> FastAPI:
    app = FastAPI(title="TrialProof tenants")
    if service is None:
        from sqlalchemy import create_engine
        service = TenantService(RegionRouter.from_env(), create_engine(os.environ["DIRECTORY_DB"]))
    secret = auth_secret or os.environ["AUTH_SECRET"].encode()
    networks = allowed_networks or os.environ["ALLOWED_CLIENT_NETWORKS"].split(",")
    app.state.service = service

    def svc(request: Request) -> TenantService:
        return request.app.state.service

    def admin_principal(request: Request, authorization: str | None = Header(default=None)) -> Principal:
        """Source check, then server-verified identity, then role authority."""
        if not source_allowed(request.client.host if request.client else None, networks):
            raise HTTPException(403, "request source not permitted")
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "authentication required")
        try:
            who = verify_token(secret, authorization[7:])
        except AuthError:
            raise HTTPException(401, "invalid or expired credentials")
        if "platform_admin" not in who.roles:
            raise HTTPException(403, "admin authority required")
        return who

    def require_admin(who: Principal = Depends(admin_principal)) -> str:
        return who.user_id

    def user_out(u, tomb=None) -> UserOut:
        return UserOut(user_id=u.id, idp_subject=u.idp_subject, status="removed" if tomb else "active",
                       created_at=u.created_at)

    def sso_out(c) -> SsoOut:
        return SsoOut(version=c.version, protocol=c.protocol, issuer=c.issuer, sso_url=c.sso_url,
                      client_id=c.client_id)

    @app.post("/tenants", response_model=TenantOut, status_code=201)
    def create_tenant(body: TenantCreate, actor: str = Depends(require_admin),
                      s: TenantService = Depends(svc)):
        try:
            t = s.create(actor=actor, name=body.name, domain=body.domain, region=body.region,
                         logo_url=body.branding.logo_url, primary_color=body.branding.primary_color)
        except DomainTaken:
            raise HTTPException(409, "domain already in use")
        return to_out(t)

    @app.get("/tenants/{tenant_id}", response_model=TenantOut)
    def get_tenant(tenant_id: str, actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        try:
            return to_out(s.get(tenant_id))
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.get("/tenants/{tenant_id}/audit", response_model=list[AuditOut])
    def tenant_audit(tenant_id: str, actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        try:
            return [AuditOut(occurred_at=a.occurred_at, actor=a.actor, action=a.action, detail=a.detail)
                    for a in s.audit(tenant_id)]
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.get("/tenants", response_model=list[TenantOut])
    def list_tenants(actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        return [to_out(t) for t in s.list_tenants()]

    @app.get("/tenants/{tenant_id}/verify")
    def verify_tenant(tenant_id: str, actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        try:
            return s.verify(tenant_id)
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.get("/tenants/{tenant_id}/export")
    def export_tenant(tenant_id: str, format: Literal["json", "text"] = "json",
                      actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        """Complete copy (config, full audit trail, integrity result) in electronic or readable form."""
        try:
            t, entries, check = s.get(tenant_id), s.audit(tenant_id), s.verify(tenant_id)
            flags = s.list_flags(tenant_id)
            roles = [RoleOut(name=r.name, version=r.version, permissions=json.loads(r.permissions))
                     for r in s.list_roles(tenant_id)]
            users = [user_out(u, tb) for u, tb in s.list_users(tenant_id)]
            try:
                sso = sso_out(s.get_sso(tenant_id))
            except SsoNotConfigured:
                sso = None
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")
        audit = [AuditOut(occurred_at=a.occurred_at, actor=a.actor, action=a.action, detail=a.detail)
                 for a in entries]
        if format == "json":
            return {"tenant": to_out(t), "roles": roles, "sso": sso, "users": users, "unblinded_flags": [flag_out(f) for f in flags],
                    "audit_trail": audit, "integrity": check, "record_hash": t.record_hash,
                    "unblinded_flag_hashes": {f.id: f.record_hash for f in flags}, "audit_entry_hashes": [a.entry_hash for a in entries]}
        lines = [f"Tenant {t.id}", f"Name: {t.name}", f"Domain: {t.domain}", f"Data region: {t.region}",
                 f"Logo: {t.branding_logo_url}", f"Primary colour: {t.branding_primary_color}",
                 f"Created: {iso(t.created_at)} by {t.created_by}", f"Record hash: {t.record_hash}",
                 f"Integrity: {'intact' if check['intact'] else 'ALTERED - ' + '; '.join(check['problems'])}",
                 "", "Unblinded flags:"]
        lines += [f"  {f.target_type} {f.target_ref}  roles: {', '.join(json.loads(f.unblinded_roles))}  "
                  f"{f.signer_meaning} {iso(f.created_at)} by {f.signer_name} ({f.created_by})  hash {f.record_hash}" for f in flags]
        lines += ["  (none)"] if not flags else []
        lines += ["", "Roles:"] + [f"  {r.name} v{r.version}: {', '.join(r.permissions)}" for r in roles]
        lines += ["", "SSO: " + (f"{sso.protocol} {sso.issuer} (MFA required)" if sso else "not configured"),
                  "", "Users:"] + [f"  {u.user_id}  {u.idp_subject}  {u.status}" for u in users]
        lines += ["", "Audit trail:"]
        lines += [f"  {iso(a.occurred_at)}  {a.actor}  {a.action}  {a.detail}" for a in entries]
        return PlainTextResponse("\n".join(lines) + "\n")

    @app.post("/tenants/{tenant_id}/unblinded-flags", response_model=UnblindedFlagOut, status_code=201)
    def flag_unblinded(tenant_id: str, body: UnblindedFlagCreate, who: Principal = Depends(admin_principal),
                       s: TenantService = Depends(svc)):
        if not who.name:
            raise HTTPException(403, "identity has no printed name; cannot record who flagged")
        try:
            s.verify_signature(tenant_id, who.user_id, body.signature.user_id, body.signature.password)
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")
        except SignatureRejected as e:
            raise HTTPException(423 if e.locked else 401, "signature rejected")
        try:
            return flag_out(s.flag_unblinded(tenant_id, who.user_id, body.target_type, body.target_ref,
                                             body.unblinded_roles, who.name, body.meaning))
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")
        except FlagExists:
            raise HTTPException(409, "item already flagged as unblinded")

    @app.post("/tenants/{tenant_id}/credentials", status_code=201)
    def enrol_credential(tenant_id: str, body: CredentialEnrol, who: Principal = Depends(admin_principal),
                         s: TenantService = Depends(svc)):
        """A user sets their own signing password; nobody can enrol or replace it for someone else."""
        try:
            s.enrol_credential(tenant_id, who.user_id, body.password)
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")
        except CredentialExists:
            raise HTTPException(409, "credential already exists for this user")
        return {"user_id": who.user_id}

    @app.get("/tenants/{tenant_id}/unblinded-flags", response_model=list[UnblindedFlagOut])
    def list_flags(tenant_id: str, actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        try:
            return [flag_out(f) for f in s.list_flags(tenant_id)]
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.get("/tenants/{tenant_id}/roles", response_model=list[RoleOut])
    def list_roles(tenant_id: str, actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        try:
            return [RoleOut(name=r.name, version=r.version, permissions=json.loads(r.permissions))
                    for r in s.list_roles(tenant_id)]
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.put("/tenants/{tenant_id}/roles/{name}", response_model=RoleOut)
    def update_role(tenant_id: str, name: str, body: RoleUpdate, actor: str = Depends(require_admin),
                    s: TenantService = Depends(svc)):
        try:
            r = s.update_role(tenant_id, actor, name, body.permissions)
        except (TenantNotFound, RoleNotFound):
            raise HTTPException(404, "tenant or role not found")
        return RoleOut(name=r.name, version=r.version, permissions=json.loads(r.permissions))

    @app.put("/tenants/{tenant_id}/sso", response_model=SsoOut)
    def configure_sso(tenant_id: str, body: SsoIn, actor: str = Depends(require_admin),
                      s: TenantService = Depends(svc)):
        try:
            return sso_out(s.configure_sso(tenant_id, actor, body.protocol, body.issuer, body.sso_url,
                                           body.client_id))
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.get("/tenants/{tenant_id}/sso", response_model=SsoOut)
    def get_sso(tenant_id: str, actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        try:
            return sso_out(s.get_sso(tenant_id))
        except (TenantNotFound, SsoNotConfigured):
            raise HTTPException(404, "tenant or SSO configuration not found")

    @app.post("/tenants/{tenant_id}/users", response_model=UserOut, status_code=201)
    def create_user(tenant_id: str, body: UserCreate, actor: str = Depends(require_admin),
                    s: TenantService = Depends(svc)):
        try:
            return user_out(s.create_user(tenant_id, actor, body.idp_subject))
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")
        except UserExists:
            raise HTTPException(409, "identity provider subject already linked to a user")

    @app.get("/tenants/{tenant_id}/users", response_model=list[UserOut])
    def list_users(tenant_id: str, actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        try:
            return [user_out(u, t) for u, t in s.list_users(tenant_id)]
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.delete("/tenants/{tenant_id}/users/{user_id}", status_code=204)
    def remove_user(tenant_id: str, user_id: str, actor: str = Depends(require_admin),
                    s: TenantService = Depends(svc)):
        try:
            s.remove_user(tenant_id, actor, user_id)
        except (TenantNotFound, UserNotFound):
            raise HTTPException(404, "tenant or user not found")
        except UserAlreadyRemoved:
            raise HTTPException(409, "user already removed")

    return app
