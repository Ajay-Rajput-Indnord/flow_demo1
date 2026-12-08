import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.auth import AuthError, issue_token, verify_token
from app.models import Role, User
from app.regions import Region
from tests.test_tenants import ADMIN, SECRET, body, env  # noqa: F401  (env is a fixture)

OTHER = {"Authorization": "Bearer " + issue_token(SECRET, "u2", ["viewer"], name="Vi Ewer")}
NO_MFA = {"Authorization": "Bearer " + issue_token(SECRET, "admin1", ["platform_admin"], name="Ada", mfa=False)}
SSO = {"protocol": "oidc", "issuer": "https://idp.example.com", "sso_url": "https://idp.example.com/auth",
       "client_id": "trialproof"}


def mk(client):
    return client.post("/tenants", json=body(), headers=ADMIN).json()["id"]


# --- default roles ---------------------------------------------------------------------------

def test_default_roles_exist_on_creation(env):
    client, router = env
    tid = mk(client)
    roles = client.get(f"/tenants/{tid}/roles", headers=ADMIN).json()
    names = {r["name"] for r in roles}
    assert {"tenant_admin", "inspector", "data_manager", "quality_auditor"} <= names
    assert all(r["permissions"] for r in roles)
    actions = [a["action"] for a in client.get(f"/tenants/{tid}/audit", headers=ADMIN).json()]
    assert "roles.defaults" in actions


def test_roles_stored_in_tenant_region(env):
    client, router = env
    tid = mk(client)
    with Session(router.engine(Region.EU)) as s:
        assert s.scalars(select(Role).where(Role.tenant_id == tid)).first()
    with Session(router.engine(Region.US)) as s:
        assert s.scalars(select(Role)).first() is None


def test_only_authorised_admin_changes_roles(env):
    client, _ = env
    tid = mk(client)
    url, payload = f"/tenants/{tid}/roles/inspector", {"permissions": ["document.read", "audit.read"]}
    assert client.put(url, json=payload).status_code == 401
    assert client.put(url, json=payload, headers=OTHER).status_code == 403
    assert client.put(url, json=payload, headers=NO_MFA).status_code == 401
    r = client.put(url, json=payload, headers=ADMIN)
    assert r.status_code == 200 and r.json()["permissions"] == ["audit.read", "document.read"]
    cur = {x["name"]: x for x in client.get(f"/tenants/{tid}/roles", headers=ADMIN).json()}
    assert cur["inspector"]["permissions"] == ["audit.read", "document.read"] and cur["inspector"]["version"] == 2
    audit = client.get(f"/tenants/{tid}/audit", headers=ADMIN).json()
    assert audit[-1]["action"] == "role.update" and audit[-1]["actor"] == "admin1"


def test_unknown_role_and_bad_permissions(env):
    client, _ = env
    tid = mk(client)
    assert client.put(f"/tenants/{tid}/roles/nope", json={"permissions": ["a.b"]}, headers=ADMIN).status_code == 404
    assert client.put(f"/tenants/{tid}/roles/inspector", json={"permissions": []}, headers=ADMIN).status_code == 422


def test_role_history_cannot_be_edited_in_db(env):
    client, router = env
    mk(client)
    with Session(router.engine(Region.EU)) as s, pytest.raises(DBAPIError):
        s.execute(text("UPDATE roles SET permissions='[]'"))
    with Session(router.engine(Region.EU)) as s, pytest.raises(DBAPIError):
        s.execute(text("DELETE FROM roles"))


# --- SSO + MFA -------------------------------------------------------------------------------

def test_every_endpoint_requires_sso_session_and_mfa(env):
    client, _ = env
    tid = mk(client)
    for path in ("", f"/{tid}", f"/{tid}/roles", f"/{tid}/users", f"/{tid}/sso", f"/{tid}/audit"):
        assert client.get("/tenants" + path).status_code == 401
        assert client.get("/tenants" + path, headers=NO_MFA).status_code == 401
        assert client.get("/tenants" + path, headers={"Authorization": "Bearer junk"}).status_code == 401


def test_token_without_mfa_claim_rejected():
    import base64, hashlib, hmac, json, time
    b = base64.urlsafe_b64encode(json.dumps({"sub": "x", "roles": [], "exp": int(time.time()) + 60}).encode()).decode()
    tok = f"{b}.{hmac.new(SECRET, b.encode(), hashlib.sha256).hexdigest()}"
    with pytest.raises(AuthError):
        verify_token(SECRET, tok)


def test_sso_config_saved_audited_and_mfa_enforced(env):
    client, _ = env
    tid = mk(client)
    assert client.get(f"/tenants/{tid}/sso", headers=ADMIN).status_code == 404
    r = client.put(f"/tenants/{tid}/sso", json=SSO, headers=ADMIN)
    assert r.status_code == 200 and r.json()["mfa_required"] is True and r.json()["version"] == 1
    assert client.put(f"/tenants/{tid}/sso", json=SSO, headers=OTHER).status_code == 403
    r = client.put(f"/tenants/{tid}/sso", json={**SSO, "mfa_required": False}, headers=ADMIN)
    assert r.status_code == 422  # MFA cannot be switched off
    assert client.get(f"/tenants/{tid}/audit", headers=ADMIN).json()[-1]["action"] == "sso.configure"


@pytest.mark.parametrize("bad", [{"protocol": "ldap"}, {"sso_url": "http://idp.example.com"}, {"client_id": None}])
def test_sso_config_validation(env, bad):
    client, _ = env
    tid = mk(client)
    assert client.put(f"/tenants/{tid}/sso", json={**SSO, **bad}, headers=ADMIN).status_code == 422


# --- unique, immutable user IDs --------------------------------------------------------------

def add_user(client, tid, subject="sub-1", **extra):
    return client.post(f"/tenants/{tid}/users", json={"idp_subject": subject, **extra}, headers=ADMIN)


def test_user_gets_generated_id(env):
    client, _ = env
    tid = mk(client)
    a, b = add_user(client, tid, "s1"), add_user(client, tid, "s2")
    assert a.status_code == b.status_code == 201
    assert a.json()["user_id"] != b.json()["user_id"] and a.json()["idp_subject"] == "s1"
    assert client.get(f"/tenants/{tid}/audit", headers=ADMIN).json()[-1]["action"] == "user.create"


def test_duplicate_subject_rejected(env):
    client, _ = env
    tid = mk(client)
    assert add_user(client, tid).status_code == 201
    assert add_user(client, tid).status_code == 409


def test_caller_cannot_choose_user_id(env):
    client, _ = env
    tid = mk(client)
    uid = add_user(client, tid).json()["user_id"]
    assert add_user(client, tid, "other", user_id=uid).status_code == 422
    assert len(client.get(f"/tenants/{tid}/users", headers=ADMIN).json()) == 1


def test_removed_user_is_tombstoned_and_never_reused(env):
    client, router = env
    tid = mk(client)
    uid = add_user(client, tid).json()["user_id"]
    assert client.delete(f"/tenants/{tid}/users/{uid}", headers=ADMIN).status_code == 204
    assert client.delete(f"/tenants/{tid}/users/{uid}", headers=ADMIN).status_code == 409
    assert add_user(client, tid).status_code == 409  # subject of a removed user stays reserved
    users = client.get(f"/tenants/{tid}/users", headers=ADMIN).json()
    assert users[0]["user_id"] == uid and users[0]["status"] == "removed"
    assert add_user(client, tid, "fresh").json()["user_id"] != uid
    with Session(router.engine(Region.EU)) as s, pytest.raises(DBAPIError):
        s.execute(text("DELETE FROM users"))
    with Session(router.engine(Region.EU)) as s, pytest.raises(DBAPIError):
        s.execute(text("UPDATE users SET id='x'"))
    assert client.delete(f"/tenants/{tid}/users/missing", headers=ADMIN).status_code == 404


def test_user_admin_requires_authority(env):
    client, _ = env
    tid = mk(client)
    assert client.post(f"/tenants/{tid}/users", json={"idp_subject": "x"}, headers=OTHER).status_code == 403
    assert client.post(f"/tenants/{tid}/users", json={"idp_subject": "x"}).status_code == 401


def test_export_includes_roles_sso_and_users(env):
    client, _ = env
    tid = mk(client)
    client.put(f"/tenants/{tid}/sso", json=SSO, headers=ADMIN)
    add_user(client, tid)
    j = client.get(f"/tenants/{tid}/export", headers=ADMIN).json()
    assert len(j["roles"]) == 7 and j["sso"]["mfa_required"] is True and len(j["users"]) == 1 and j["integrity"]["intact"]
    t = client.get(f"/tenants/{tid}/export?format=text", headers=ADMIN).text
    assert "Roles:" in t and "MFA required" in t and "sub-1" in t
