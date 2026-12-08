import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from app.auth import issue_token
from app.main import create_app
from app.models import Tenant
from app.regions import Region, RegionRouter
from app.service import TenantService

os.environ.setdefault("INTEGRITY_KEY", "test-integrity-key")
SECRET = b"test-secret"
ADMIN = {"Authorization": "Bearer " + issue_token(SECRET, "admin1", ["platform_admin"], name="Ada Admin")}


@pytest.fixture
def env(tmp_path):
    urls = {Region.EU: f"sqlite:///{tmp_path}/eu.db", Region.US: f"sqlite:///{tmp_path}/us.db"}
    router = RegionRouter(urls)
    svc = TenantService(router, create_engine(f"sqlite:///{tmp_path}/dir.db"))
    app = create_app(svc, auth_secret=SECRET, allowed_networks=["10.0.0.0/8"])
    return TestClient(app, client=("10.0.0.5", 5000)), router


def body(region="EU", domain="acme.example.com"):
    return {"name": "Acme", "domain": domain, "region": region,
            "branding": {"logo_url": "https://x/l.png", "primary_color": "#112233"}}


def rows(router, region):
    with Session(router.engine(region)) as s:
        return list(s.scalars(select(Tenant)))


def test_region_is_applied_eu(env):
    client, router = env
    r = client.post("/tenants", json=body("EU"), headers=ADMIN)
    assert r.status_code == 201
    assert r.json()["region"] == "EU"
    assert [t.id for t in rows(router, Region.EU)] == [r.json()["id"]]
    assert rows(router, Region.US) == []


def test_region_is_applied_us(env):
    client, router = env
    client.post("/tenants", json=body("US"), headers=ADMIN)
    assert len(rows(router, Region.US)) == 1 and rows(router, Region.EU) == []


def test_config_stored_and_audited_in_region(env):
    client, router = env
    tid = client.post("/tenants", json=body(), headers=ADMIN).json()["id"]
    got = client.get(f"/tenants/{tid}", headers=ADMIN).json()
    assert got["domain"] == "acme.example.com" and got["branding"]["primary_color"] == "#112233"
    audit = client.get(f"/tenants/{tid}/audit", headers=ADMIN).json()
    assert audit[0]["action"] == "tenant.create" and audit[0]["actor"] == "admin1" and audit[0]["occurred_at"]


@pytest.mark.parametrize("region", ["AP", "eu", ""])
def test_invalid_region_rejected(env, region):
    client, _ = env
    assert client.post("/tenants", json=body(region), headers=ADMIN).status_code == 422


def test_non_admin_refused(env):
    client, router = env
    assert client.post("/tenants", json=body()).status_code == 401
    h = {"Authorization": "Bearer " + issue_token(SECRET, "u", ["viewer"])}
    assert client.post("/tenants", json=body(), headers=h).status_code == 403
    forged = {"X-User-Id": "admin1", "X-User-Roles": "platform_admin"}
    assert client.post("/tenants", json=body(), headers=forged).status_code == 401
    bad = {"Authorization": "Bearer " + issue_token(b"other", "a", ["platform_admin"])}
    assert client.post("/tenants", json=body(), headers=bad).status_code == 401
    expired = {"Authorization": "Bearer " + issue_token(SECRET, "a", ["platform_admin"], ttl=-5)}
    assert client.post("/tenants", json=body(), headers=expired).status_code == 401
    assert rows(router, Region.EU) == []


def test_duplicate_domain_conflict_across_regions(env):
    client, router = env
    assert client.post("/tenants", json=body("EU"), headers=ADMIN).status_code == 201
    assert client.post("/tenants", json=body("US"), headers=ADMIN).status_code == 409
    assert rows(router, Region.US) == []


def test_router_requires_every_region_and_distinct_dbs(tmp_path):
    with pytest.raises(ValueError):
        RegionRouter({Region.EU: "sqlite://"})
    with pytest.raises(ValueError):
        RegionRouter({Region.EU: "sqlite:///a.db", Region.US: "sqlite:///a.db"})


def test_untrusted_source_refused(env):
    client, router = env
    app = client.app
    outside = TestClient(app, client=("203.0.113.9", 1))
    assert outside.post("/tenants", json=body(), headers=ADMIN).status_code == 403
    assert rows(router, Region.EU) == []


def test_audit_trail_append_only_at_database(env):
    client, router = env
    tid = client.post("/tenants", json=body(), headers=ADMIN).json()["id"]
    for stmt in ("UPDATE audit_trail SET actor='x'", "DELETE FROM audit_trail", "DELETE FROM tenants"):
        with pytest.raises(Exception, match="append-only"):
            with router.engine(Region.EU).begin() as c:
                c.execute(text(stmt))
    assert client.get(f"/tenants/{tid}/verify", headers=ADMIN).json() == {"intact": True, "problems": []}


def test_alteration_detected(env):
    client, router = env
    tid = client.post("/tenants", json=body(), headers=ADMIN).json()["id"]
    with router.engine(Region.EU).begin() as c:
        c.execute(text("DROP TRIGGER tenants_no_update"))
        c.execute(text("UPDATE tenants SET name='Evil'"))
    v = client.get(f"/tenants/{tid}/verify", headers=ADMIN).json()
    assert v["intact"] is False and "tenant record altered" in v["problems"]
    assert "ALTERED" in client.get(f"/tenants/{tid}/export?format=text", headers=ADMIN).text


def test_audit_tamper_detected_when_triggers_removed(env):
    client, router = env
    tid = client.post("/tenants", json=body(), headers=ADMIN).json()["id"]
    with router.engine(Region.EU).begin() as c:
        c.execute(text("DROP TRIGGER audit_trail_no_update"))
        c.execute(text("UPDATE audit_trail SET actor='mallory'"))
    assert client.get(f"/tenants/{tid}/verify", headers=ADMIN).json()["intact"] is False


def test_list_and_export(env):
    client, _ = env
    tid = client.post("/tenants", json=body("EU"), headers=ADMIN).json()["id"]
    client.post("/tenants", json=body("US", "b.example.com"), headers=ADMIN)
    assert len(client.get("/tenants", headers=ADMIN).json()) == 2
    j = client.get(f"/tenants/{tid}/export", headers=ADMIN).json()
    assert j["tenant"]["region"] == "EU" and j["integrity"]["intact"] and len(j["audit_trail"]) == 2  # tenant.create + roles.defaults
    t = client.get(f"/tenants/{tid}/export?format=text", headers=ADMIN)
    assert "Data region: EU" in t.text and "tenant.create" in t.text and "intact" in t.text
    assert client.get(f"/tenants/{tid}/export").status_code == 401


# --- unblinded markers --------------------------------------------------------------------------

PW = "correct horse battery"


def flag_body(t="document_type", ref="randomisation_list", roles=("unblinded_statistician", "dsmb"),
              user="admin1", password=PW):
    return {"target_type": t, "target_ref": ref, "unblinded_roles": list(roles),
            "signature": {"user_id": user, "password": password}}


def mk_tenant(client, region="EU", domain="acme.example.com"):
    tid = client.post("/tenants", json=body(region, domain), headers=ADMIN).json()["id"]
    assert client.post(f"/tenants/{tid}/credentials", json={"password": PW}, headers=ADMIN).status_code == 201
    return tid


def test_flag_stored_and_audited(env):
    client, router = env
    tid = mk_tenant(client)
    r = client.post(f"/tenants/{tid}/unblinded-flags", json=flag_body(), headers=ADMIN)
    assert r.status_code == 201 and r.json()["unblinded_roles"] == ["dsmb", "unblinded_statistician"]
    assert client.get(f"/tenants/{tid}/unblinded-flags", headers=ADMIN).json()[0]["target_ref"] == "randomisation_list"
    entry = [a for a in client.get(f"/tenants/{tid}/audit", headers=ADMIN).json() if a["action"] == "unblinded.flag"]
    assert len(entry) == 1 and entry[0]["actor"] == "admin1" and entry[0]["occurred_at"]
    assert "randomisation_list" in entry[0]["detail"] and "dsmb" in entry[0]["detail"]
    assert client.get(f"/tenants/{tid}/verify", headers=ADMIN).json()["intact"] is True


@pytest.mark.parametrize("target_type", ["trial", "document_type", "field"])
def test_all_target_types(env, target_type):
    client, _ = env
    tid = mk_tenant(client)
    assert client.post(f"/tenants/{tid}/unblinded-flags", json=flag_body(target_type, "x"),
                       headers=ADMIN).status_code == 201


def test_flag_validation_and_authority(env):
    client, router = env
    tid = mk_tenant(client)
    url = f"/tenants/{tid}/unblinded-flags"
    assert client.post(url, json=flag_body("page"), headers=ADMIN).status_code == 422
    assert client.post(url, json=flag_body(roles=()), headers=ADMIN).status_code == 422
    assert client.post(url, json=flag_body(roles=("Bad Role!",)), headers=ADMIN).status_code == 422
    viewer = {"Authorization": "Bearer " + issue_token(SECRET, "u", ["viewer"])}
    assert client.post(url, json=flag_body(), headers=viewer).status_code == 403
    assert client.post(url, json=flag_body()).status_code == 401
    assert client.post(f"/tenants/nope/unblinded-flags", json=flag_body(), headers=ADMIN).status_code == 404
    assert client.get(url, headers=ADMIN).json() == []


def test_duplicate_flag_conflict_and_tamper_detection(env):
    client, router = env
    tid = mk_tenant(client)
    url = f"/tenants/{tid}/unblinded-flags"
    assert client.post(url, json=flag_body(), headers=ADMIN).status_code == 201
    assert client.post(url, json=flag_body(roles=("other",)), headers=ADMIN).status_code == 409
    with pytest.raises(Exception, match="append-only"):
        with router.engine(Region.EU).begin() as c:
            c.execute(text("DELETE FROM unblinded_flags"))
    with router.engine(Region.EU).begin() as c:
        c.execute(text("DROP TRIGGER unblinded_flags_no_update"))
        c.execute(text("UPDATE unblinded_flags SET unblinded_roles='[\"everyone\"]'"))
    assert client.get(f"/tenants/{tid}/verify", headers=ADMIN).json()["intact"] is False


def test_flag_stored_in_tenant_region_only(env):
    client, router = env
    tid = mk_tenant(client, "US")
    client.post(f"/tenants/{tid}/unblinded-flags", json=flag_body(), headers=ADMIN)
    for region, n in ((Region.US, 1), (Region.EU, 0)):
        with router.engine(region).begin() as c:
            assert c.execute(text("SELECT count(*) FROM unblinded_flags")).scalar() == n


def test_export_includes_unblinded_flags(env):
    client, _ = env
    tid = mk_tenant(client)
    empty = client.get(f"/tenants/{tid}/export?format=text", headers=ADMIN).text
    assert "Unblinded flags:\n  (none)" in empty
    client.post(f"/tenants/{tid}/unblinded-flags", json=flag_body(), headers=ADMIN)
    j = client.get(f"/tenants/{tid}/export", headers=ADMIN).json()
    assert j["unblinded_flags"][0]["unblinded_roles"] == ["dsmb", "unblinded_statistician"]
    assert list(j["unblinded_flag_hashes"]) == [j["unblinded_flags"][0]["id"]]
    t = client.get(f"/tenants/{tid}/export?format=text", headers=ADMIN).text
    assert "document_type randomisation_list" in t and "dsmb, unblinded_statistician" in t and "authorised" in t and "by Ada Admin (admin1)" in t


def test_records_immutable_at_database_and_hash_is_keyed(env, monkeypatch):
    client, router = env
    tid = mk_tenant(client)
    client.post(f"/tenants/{tid}/unblinded-flags", json=flag_body(), headers=ADMIN)
    for stmt in ("UPDATE tenants SET name='x'", "UPDATE unblinded_flags SET target_ref='x'"):
        with pytest.raises(Exception, match="append-only"):
            with router.engine(Region.EU).begin() as c:
                c.execute(text(stmt))
    # someone without the server key cannot recompute valid hashes
    monkeypatch.setenv("INTEGRITY_KEY", "wrong-key")
    assert client.get(f"/tenants/{tid}/verify", headers=ADMIN).json()["intact"] is False


def test_flag_records_signer_name_and_meaning(env):
    client, _ = env
    tid = mk_tenant(client)
    r = client.post(f"/tenants/{tid}/unblinded-flags", json={**flag_body(), "meaning": "approved"}, headers=ADMIN)
    assert r.json()["signer_name"] == "Ada Admin" and r.json()["signer_meaning"] == "approved"
    assert client.post(f"/tenants/{tid}/unblinded-flags", json={**flag_body("field", "f"), "meaning": "x"},
                       headers=ADMIN).status_code == 422
    audit = [a for a in client.get(f"/tenants/{tid}/audit", headers=ADMIN).json() if a["action"] == "unblinded.flag"]
    assert "Ada Admin" in audit[0]["detail"] and "approved" in audit[0]["detail"]
    text_copy = client.get(f"/tenants/{tid}/export?format=text", headers=ADMIN).text
    assert "approved" in text_copy and "Ada Admin" in text_copy
    nameless = {"Authorization": "Bearer " + issue_token(SECRET, "a2", ["platform_admin"])}
    assert client.post(f"/tenants/{tid}/unblinded-flags", json=flag_body("field", "g"), headers=nameless).status_code == 403


def sig_failures(client, tid):
    return [a for a in client.get(f"/tenants/{tid}/audit", headers=ADMIN).json() if a["action"] == "signature.failed"]


def test_signing_requires_reentered_id_and_password_every_time(env):
    client, _ = env
    tid = mk_tenant(client)
    url = f"/tenants/{tid}/unblinded-flags"
    assert client.post(url, json={k: v for k, v in flag_body().items() if k != "signature"},
                       headers=ADMIN).status_code == 422
    assert client.post(url, json=flag_body(password="wrong password!!"), headers=ADMIN).status_code == 401
    assert client.post(url, json=flag_body(user="someone_else"), headers=ADMIN).status_code == 401
    assert client.get(url, headers=ADMIN).json() == []
    assert client.post(url, json=flag_body("field", "a"), headers=ADMIN).status_code == 201
    # a consecutive signing in the same session needs the password again
    assert client.post(url, json=flag_body("field", "b", password="nope nope nope"), headers=ADMIN).status_code == 401
    assert client.post(url, json=flag_body("field", "b"), headers=ADMIN).status_code == 201
    assert len(sig_failures(client, tid)) == 3
    assert PW not in client.get(f"/tenants/{tid}/export?format=text", headers=ADMIN).text


def test_lockout_after_repeated_failures(env):
    client, _ = env
    tid = mk_tenant(client)
    url = f"/tenants/{tid}/unblinded-flags"
    codes = [client.post(url, json=flag_body(password=f"bad password {i}"), headers=ADMIN).status_code for i in range(5)]
    assert codes == [401, 401, 401, 401, 423]  # the fifth failure triggers the lockout
    assert client.post(url, json=flag_body(), headers=ADMIN).status_code == 423  # right password, still locked
    assert client.get(url, headers=ADMIN).json() == []
    assert any("locked" in f["detail"] for f in sig_failures(client, tid))


def test_credential_rules(env):
    client, router = env
    tid = mk_tenant(client)
    url = f"/tenants/{tid}/credentials"
    assert client.post(url, json={"password": PW}, headers=ADMIN).status_code == 409
    assert client.post(url, json={"password": "short"}, headers=ADMIN).status_code == 422
    other = {"Authorization": "Bearer " + issue_token(SECRET, "admin2", ["platform_admin"], name="Bo")}
    assert client.post(url, json={"password": "another long password"}, headers=other).status_code == 201
    # admin2 cannot sign as admin1 even knowing nothing, and enrolment cannot target another user
    assert client.post(f"/tenants/{tid}/unblinded-flags", json=flag_body(user="admin1"), headers=other).status_code == 401
    with pytest.raises(Exception, match="append-only"):
        with router.engine(Region.EU).begin() as c:
            c.execute(text("UPDATE signing_credentials SET user_id='x'"))
    with router.engine(Region.EU).begin() as c:
        stored = c.execute(text("SELECT password_hash, salt FROM signing_credentials")).all()
    assert all(PW not in h and PW not in s for h, s in stored)
