import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import text

from app.regions import Region
from tests.test_tenants import ADMIN, body, env  # noqa: F401

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUB = KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                    serialization.PublicFormat.SubjectPublicKeyInfo).decode()
ISS, AUD = "https://idp.example.com", "trialproof"


def idp_token(sub="alice", amr=("pwd", "otp"), key=KEY, exp=300, aud=AUD, **extra):
    now = int(time.time())
    claims = {"iss": ISS, "aud": aud, "sub": sub, "iat": now, "exp": now + exp, "amr": list(amr), **extra}
    return jwt.encode(claims, key, algorithm="RS256")


@pytest.fixture
def tenant(env):
    client, router = env
    tid = client.post("/tenants", json=body(), headers=ADMIN).json()["id"]
    r = client.put(f"/tenants/{tid}/idp", headers=ADMIN, json={
        "protocol": "oidc", "issuer": ISS, "audience": AUD, "public_key_pem": PUB})
    assert r.status_code == 204
    return client, router, tid


def mkuser(client, tid, sub="alice", roles=("reviewer",)):
    return client.post(f"/tenants/{tid}/users", headers=ADMIN,
                       json={"idp_subject": sub, "display_name": "Alice", "roles": list(roles)})


def signin(client, tid, token):
    return client.post(f"/tenants/{tid}/sso/session", json={"id_token": token})


def test_unauthenticated_access_blocked(tenant):
    client, _, tid = tenant
    for method, path in [("get", "/tenants"), ("get", f"/tenants/{tid}"), ("get", f"/tenants/{tid}/users"),
                         ("get", f"/tenants/{tid}/audit"), ("get", f"/tenants/{tid}/export"),
                         ("post", f"/tenants/{tid}/users"), ("put", f"/tenants/{tid}/idp")]:
        assert getattr(client, method)(path).status_code == 401, path
        assert getattr(client, method)(path, headers={"Authorization": "Bearer junk"}).status_code == 401


def test_signin_requires_valid_sso_and_mfa(tenant):
    client, _, tid = tenant
    mkuser(client, tid)
    assert signin(client, tid, idp_token()).status_code == 200
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    bad = [idp_token(amr=("pwd",)),                     # no second factor
           idp_token(amr=()),                           # no amr at all
           idp_token(key=other),                        # wrong signing key
           idp_token(exp=-10),                          # expired
           idp_token(aud="someone-else"),               # wrong audience
           idp_token(sub="mallory"),                    # not a provisioned user
           "garbage",
           jwt.encode({"sub": "alice"}, "x" * 40, algorithm="HS256")]
    for t in bad:
        assert signin(client, tid, t).status_code == 401
    actions = [a["action"] for a in client.get(f"/tenants/{tid}/audit", headers=ADMIN).json()]
    assert actions.count("signin.failed") == len(bad) and actions.count("signin.success") == 1


def test_signin_without_idp_configured_is_denied(env):
    client, _ = env
    tid = client.post("/tenants", json=body(), headers=ADMIN).json()["id"]
    assert signin(client, tid, idp_token()).status_code == 401
    assert signin(client, "no-such-tenant", idp_token()).status_code == 401


def test_session_token_carries_platform_id_not_idp_subject(tenant):
    client, _, tid = tenant
    uid = mkuser(client, tid).json()["id"]
    r = signin(client, tid, idp_token()).json()
    assert r["user_id"] == uid and uid != "alice"
    # a non-admin session token does not grant admin authority
    h = {"Authorization": "Bearer " + r["token"]}
    assert client.get(f"/tenants/{tid}/users", headers=h).status_code == 403


def test_user_ids_unique_and_system_generated(tenant):
    client, _, tid = tenant
    a = mkuser(client, tid, "alice").json()
    b = mkuser(client, tid, "bob").json()
    assert a["id"] != b["id"]
    assert mkuser(client, tid, "alice").status_code == 409
    # a caller-supplied ID is ignored, never honoured
    r = client.post(f"/tenants/{tid}/users", headers=ADMIN,
                    json={"idp_subject": "carol", "display_name": "C", "id": a["id"]})
    assert r.status_code == 201 and r.json()["id"] not in (a["id"], b["id"])


def test_removed_user_is_tombstoned_and_never_reusable(tenant):
    client, router, tid = tenant
    a = mkuser(client, tid).json()
    assert client.delete(f"/tenants/{tid}/users/{a['id']}", headers=ADMIN).status_code == 204
    assert signin(client, tid, idp_token()).status_code == 401        # removed users cannot sign in
    assert mkuser(client, tid).status_code == 409                     # subject link stays reserved
    assert client.delete(f"/tenants/{tid}/users/{a['id']}", headers=ADMIN).status_code == 404
    users = client.get(f"/tenants/{tid}/users", headers=ADMIN).json()
    assert users[0]["id"] == a["id"] and users[0]["removed_at"] and users[0]["removed_by"] == "admin1"
    with router.engine(Region.EU).begin() as c:
        for stmt in ("DELETE FROM users", "UPDATE users SET idp_subject='x'",
                     "DELETE FROM user_tombstones"):
            with pytest.raises(Exception, match="append-only"):
                c.execute(text(stmt))


def test_changes_audited_and_verify_intact(tenant):
    client, router, tid = tenant
    a = mkuser(client, tid).json()
    client.delete(f"/tenants/{tid}/users/{a['id']}", headers=ADMIN)
    actions = [x["action"] for x in client.get(f"/tenants/{tid}/audit", headers=ADMIN).json()]
    assert {"idp.configure", "user.create", "user.remove"} <= set(actions)
    assert client.get(f"/tenants/{tid}/verify", headers=ADMIN).json()["intact"]


def test_saml_and_weak_algorithms_rejected(tenant):
    client, _, tid = tenant
    for extra in ({"protocol": "saml"}, {"algorithm": "HS256"}, {"algorithm": "none"}):
        payload = {"protocol": "oidc", "issuer": ISS, "audience": AUD, "public_key_pem": PUB, **extra}
        assert client.put(f"/tenants/{tid}/idp", headers=ADMIN, json=payload).status_code == 422
