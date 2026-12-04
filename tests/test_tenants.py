import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from app.auth import issue_token
from app.main import create_app
from app.models import Tenant
from app.regions import Region, RegionRouter
from app.service import TenantService

SECRET = b"test-secret"
ADMIN = {"Authorization": "Bearer " + issue_token(SECRET, "admin1", ["platform_admin"])}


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
    assert j["tenant"]["region"] == "EU" and j["integrity"]["intact"] and len(j["audit_trail"]) == 1
    t = client.get(f"/tenants/{tid}/export?format=text", headers=ADMIN)
    assert "Data region: EU" in t.text and "tenant.create" in t.text and "intact" in t.text
    assert client.get(f"/tenants/{tid}/export").status_code == 401
