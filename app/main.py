import json
import os
import re
from datetime import datetime
from typing import Annotated, Literal

from fastapi.responses import PlainTextResponse
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from .auth import AuthError, Principal, issue_token, source_allowed, verify_token
from .sso import SsoError, validate_id_token
from .integrity import iso
from .credentials import MIN_LENGTH
from .regions import Region, RegionRouter
from .service import CredentialExists, DomainTaken, UserConflict, UserNotFound, SignatureRejected, FlagExists, TenantNotFound, TenantService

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


class IdpIn(BaseModel):
    protocol: Literal["oidc"]  # SAML is not yet supported; rejected by validation
    issuer: str = Field(min_length=1, max_length=500)
    audience: str = Field(min_length=1, max_length=500)
    public_key_pem: str = Field(min_length=1, max_length=10000)
    algorithm: Literal["RS256", "ES256"] = "RS256"


class UserCreate(BaseModel):
    idp_subject: str = Field(min_length=1, max_length=255)
    display_name: str = Field(min_length=1, max_length=200)
    roles: list[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{1,49}$")]] = Field(default=[], max_length=50)


class UserOut(BaseModel):
    id: str
    idp_subject: str
    display_name: str
    roles: list[str]
    created_at: datetime
    created_by: str
    removed_at: datetime | None = None
    removed_by: str | None = None


def user_out(u, tomb=None) -> UserOut:
    return UserOut(id=u.id, idp_subject=u.idp_subject, display_name=u.display_name, roles=json.loads(u.roles),
                   created_at=u.created_at, created_by=u.created_by,
                   removed_at=tomb.removed_at if tomb else None, removed_by=tomb.removed_by if tomb else None)


class SsoSessionIn(BaseModel):
    id_token: str = Field(min_length=1, max_length=10000)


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

    @app.put("/tenants/{tenant_id}/idp", status_code=204)
    def configure_idp(tenant_id: str, body: IdpIn, actor: str = Depends(require_admin),
                      s: TenantService = Depends(svc)):
        try:
            s.configure_idp(tenant_id, actor, protocol=body.protocol, issuer=body.issuer,
                            audience=body.audience, public_key_pem=body.public_key_pem,
                            algorithm=body.algorithm)
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.post("/tenants/{tenant_id}/users", response_model=UserOut, status_code=201)
    def create_user(tenant_id: str, body: UserCreate, actor: str = Depends(require_admin),
                    s: TenantService = Depends(svc)):
        try:
            return user_out(s.create_user(tenant_id, actor, body.idp_subject, body.display_name, body.roles))
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")
        except UserConflict:
            raise HTTPException(409, "IdP subject is already linked to a current or removed user")

    @app.get("/tenants/{tenant_id}/users", response_model=list[UserOut])
    def list_users(tenant_id: str, actor: str = Depends(require_admin), s: TenantService = Depends(svc)):
        try:
            return [user_out(u, t) for u, t in s.list_users(tenant_id)]
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")

    @app.delete("/tenants/{tenant_id}/users/{user_id}", status_code=204)
    def remove_user(tenant_id: str, user_id: str, actor: str = Depends(require_admin),
                    s: TenantService = Depends(svc)):
        """Tombstones the user; the platform ID and IdP link stay reserved forever."""
        try:
            s.remove_user(tenant_id, actor, user_id)
        except (TenantNotFound, UserNotFound):
            raise HTTPException(404, "tenant or active user not found")

    @app.post("/tenants/{tenant_id}/sso/session")
    def sso_session(tenant_id: str, body: SsoSessionIn, request: Request, s: TenantService = Depends(svc)):
        """Exchange an IdP ID token (SSO + MFA) for a short-lived platform session token."""
        if not source_allowed(request.client.host if request.client else None, networks):
            raise HTTPException(403, "request source not permitted")
        denied = HTTPException(401, "sign-in required")
        try:
            cfg = s.current_idp(tenant_id)
        except TenantNotFound:
            raise denied
        if cfg is None:
            raise denied
        try:
            subject = validate_id_token(body.id_token, issuer=cfg.issuer, audience=cfg.audience,
                                        public_key_pem=cfg.public_key_pem, algorithm=cfg.algorithm)
        except SsoError as e:
            s.record_signin(tenant_id, "unknown", False, str(e))
            raise denied
        user = s.user_for_subject(tenant_id, subject)
        if user is None:
            s.record_signin(tenant_id, "unknown", False, "no active user linked to subject")
            raise denied
        s.record_signin(tenant_id, user.id, True)
        return {"token": issue_token(secret, user.id, json.loads(user.roles), name=user.display_name),
                "user_id": user.id}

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
        except TenantNotFound:
            raise HTTPException(404, "tenant not found")
        audit = [AuditOut(occurred_at=a.occurred_at, actor=a.actor, action=a.action, detail=a.detail)
                 for a in entries]
        if format == "json":
            return {"tenant": to_out(t), "unblinded_flags": [flag_out(f) for f in flags],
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

    return app
