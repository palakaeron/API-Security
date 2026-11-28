"""Tests for Milestone 7.6: Finding Lifecycle & Remediation Tracking.

Coverage:
- PATCH /findings/{id}: status transitions, ownership enforcement, invalid values.
- POST /findings/{id}/remediations: creation always sets verification_status=pending.
- GET /findings/{id}/remediations: list ordering, ownership enforcement.
- Isolation: updating one finding's status must not affect any other finding.
- Migration 0010: upgrade from pre-0010 state preserves existing remediation rows.
- Authorization: 401 without token, 404 for cross-user access on new endpoints.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from app.database import Base, get_db, get_engine
from app.main import app
from app.models import Api, Endpoint, Finding, Project, Scan, User
from app.security.dependencies import get_current_user
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

# ---------------------------------------------------------------------------
# Shared JWT secret for auth-integrated tests
# ---------------------------------------------------------------------------

_JWT_SECRET = "lifecycle-test-secret-at-least-32-bytes!!"
_JWT_MINUTES = 60


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def lifecycle_client(tmp_path):
    """Unauthenticated-bypass client backed by a fresh SQLite database.

    Uses dependency_overrides to skip real auth so the endpoint logic is
    tested in isolation without needing a real JWT stack.
    """
    engine = get_engine(f"sqlite:///{tmp_path / 'lifecycle.db'}")
    Base.metadata.create_all(engine)

    with Session(engine) as db:
        db.add(User(id=1, email="owner@example.test", password_hash="hash"))
        db.commit()

    def override_db():
        with Session(engine) as db:
            yield db

    def override_user():
        with Session(engine) as db:
            return db.get(User, 1)

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = override_user
    try:
        yield TestClient(app), engine
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    """Real-auth client with two registered users (alice and bob)."""
    engine = get_engine(f"sqlite:///{tmp_path / 'auth-lifecycle.db'}")
    Base.metadata.create_all(engine)

    def override_db():
        with Session(engine) as db:
            yield db

    app.dependency_overrides[get_db] = override_db

    fake_settings = type(
        "Settings",
        (),
        {"jwt_secret": _JWT_SECRET, "jwt_access_token_minutes": _JWT_MINUTES},
    )()
    monkeypatch.setattr("app.routers.auth.get_settings", lambda: fake_settings)
    monkeypatch.setattr("app.security.dependencies.get_settings", lambda: fake_settings)

    client = TestClient(app)

    for email, password in (
        ("alice@example.test", "alice-password-long-enough"),
        ("bob@example.test", "bob-password-long-enough"),
    ):
        resp = client.post("/auth/register", json={"email": email, "password": password})
        assert resp.status_code == 201, f"registration failed for {email}: {resp.text}"

    def _login(email: str, password: str) -> dict:
        resp = client.post("/auth/login", json={"email": email, "password": password})
        assert resp.status_code == 200, f"login failed for {email}: {resp.text}"
        token = resp.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    alice = _login("alice@example.test", "alice-password-long-enough")
    bob = _login("bob@example.test", "bob-password-long-enough")
    try:
        yield client, alice, bob
    finally:
        app.dependency_overrides.pop(get_db, None)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_finding(engine, *, status: str = "open", dedupe_suffix: str = "") -> int:
    """Insert a minimal finding owned by user 1 and return its id."""
    with Session(engine) as db:
        project = Project(name="Test Project", owner_id=1)
        db.add(project)
        db.flush()
        api = Api(project_id=project.id, name="Test API", base_url="http://127.0.0.1:8101")
        db.add(api)
        db.flush()
        endpoint = Endpoint(api_id=api.id, path="/test", method="GET", source="spec")
        db.add(endpoint)
        db.flush()
        scan = Scan(
            api_id=api.id,
            status="completed",
            configuration={"detectors": ["misconfiguration"]},
        )
        db.add(scan)
        db.flush()
        finding = Finding(
            scan_id=scan.id,
            endpoint_id=endpoint.id,
            category="misconfiguration",
            severity="medium",
            confidence=Decimal("75.00"),
            status=status,
            dedupe_key=f"test-lifecycle-{api.id}-{dedupe_suffix}",
        )
        db.add(finding)
        db.commit()
        return finding.id


# ---------------------------------------------------------------------------
# PATCH /findings/{id}: status transitions
# ---------------------------------------------------------------------------


class TestFindingStatusUpdate:
    def test_open_to_confirmed(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.patch(f"/findings/{fid}", json={"status": "confirmed"})
        assert resp.status_code == 200
        assert resp.json()["status"] == "confirmed"

    def test_open_to_resolved(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.patch(f"/findings/{fid}", json={"status": "resolved"})
        assert resp.status_code == 200
        assert resp.json()["status"] == "resolved"

    def test_open_to_false_positive(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.patch(f"/findings/{fid}", json={"status": "false_positive"})
        assert resp.status_code == 200
        assert resp.json()["status"] == "false_positive"

    def test_resolved_back_to_open(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine, status="resolved")
        resp = client.patch(f"/findings/{fid}", json={"status": "open"})
        assert resp.status_code == 200
        assert resp.json()["status"] == "open"

    def test_invalid_status_rejected(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.patch(f"/findings/{fid}", json={"status": "invalid_value"})
        assert resp.status_code == 422

    def test_missing_status_field_rejected(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.patch(f"/findings/{fid}", json={})
        assert resp.status_code == 422

    def test_nonexistent_finding_returns_404(self, lifecycle_client) -> None:
        client, _ = lifecycle_client
        resp = client.patch("/findings/99999", json={"status": "confirmed"})
        assert resp.status_code == 404

    def test_patch_response_includes_all_finding_fields(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        data = client.patch(f"/findings/{fid}", json={"status": "confirmed"}).json()
        assert data["id"] == fid
        assert data["category"] == "misconfiguration"
        assert data["severity"] == "medium"
        assert "created_at" in data

    def test_status_applies_to_this_finding_only(self, lifecycle_client) -> None:
        """Updating one finding must not change any other finding's status."""
        client, engine = lifecycle_client
        fid1 = _make_finding(engine, dedupe_suffix="a")
        fid2 = _make_finding(engine, dedupe_suffix="b")

        resp = client.patch(f"/findings/{fid1}", json={"status": "resolved"})
        assert resp.status_code == 200

        # Verify second finding is unaffected.
        with Session(engine) as db:
            f2 = db.get(Finding, fid2)
            assert f2 is not None
            assert f2.status == "open", (
                f"finding {fid2} status changed to {f2.status!r} but should remain 'open'"
            )

    def test_status_applies_to_this_scan_finding_only(self, lifecycle_client) -> None:
        """Status update scope is explicitly per-finding, not per-scan.

        The same vulnerability type in a different scan starts as 'open'.
        """
        client, engine = lifecycle_client
        with Session(engine) as db:
            project = Project(name="Shared Project", owner_id=1)
            db.add(project)
            db.flush()
            api = Api(project_id=project.id, name="Shared API")
            db.add(api)
            db.flush()
            endpoint = Endpoint(api_id=api.id, path="/test", method="GET", source="spec")
            db.add(endpoint)
            db.flush()
            scans = [
                Scan(
                    api_id=api.id,
                    status="completed",
                    configuration={"detectors": ["misconfiguration"]},
                )
                for _ in range(2)
            ]
            db.add_all(scans)
            db.flush()
            findings = [
                Finding(
                    scan_id=scan.id,
                    endpoint_id=endpoint.id,
                    category="misconfiguration",
                    severity="medium",
                    confidence=Decimal("75.00"),
                    dedupe_key=f"cross-scan-{scan.id}",
                )
                for scan in scans
            ]
            db.add_all(findings)
            db.commit()
            fid_scan1, fid_scan2 = (finding.id for finding in findings)

        response = client.patch(f"/findings/{fid_scan1}", json={"status": "false_positive"})
        assert response.status_code == 200

        with Session(engine) as db:
            f2 = db.get(Finding, fid_scan2)
            assert f2 is not None
            assert f2.status == "open"


# ---------------------------------------------------------------------------
# POST /findings/{id}/remediations
# ---------------------------------------------------------------------------


class TestRemediationCreate:
    def test_create_with_recommendation_only(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.post(
            f"/findings/{fid}/remediations",
            json={"recommendation": "Apply strict ownership checks."},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["recommendation"] == "Apply strict ownership checks."
        assert data["notes"] is None
        assert data["finding_id"] == fid

    def test_create_with_notes(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.post(
            f"/findings/{fid}/remediations",
            json={"recommendation": "Patch the endpoint.", "notes": "Tracked in JIRA-123."},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["notes"] == "Tracked in JIRA-123."

    def test_verification_status_always_pending(self, lifecycle_client) -> None:
        """verification_status must be 'pending' regardless of what the client sends."""
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.post(
            f"/findings/{fid}/remediations",
            json={"recommendation": "Some fix.", "verification_status": "verified"},
        )
        assert resp.status_code == 201
        assert resp.json()["verification_status"] == "pending"

    def test_empty_recommendation_rejected(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.post(
            f"/findings/{fid}/remediations",
            json={"recommendation": ""},
        )
        assert resp.status_code == 422

    def test_missing_recommendation_rejected(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.post(f"/findings/{fid}/remediations", json={})
        assert resp.status_code == 422

    def test_nonexistent_finding_returns_404(self, lifecycle_client) -> None:
        client, _ = lifecycle_client
        resp = client.post(
            "/findings/99999/remediations",
            json={"recommendation": "Should 404."},
        )
        assert resp.status_code == 404

    def test_response_includes_id_and_created_at(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        data = client.post(
            f"/findings/{fid}/remediations",
            json={"recommendation": "Test."},
        ).json()
        assert "id" in data
        assert "created_at" in data


# ---------------------------------------------------------------------------
# GET /findings/{id}/remediations
# ---------------------------------------------------------------------------


class TestRemediationList:
    def test_empty_list(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        resp = client.get(f"/findings/{fid}/remediations")
        assert resp.status_code == 200
        data = resp.json()
        assert data["items"] == []
        assert data["total"] == 0

    def test_list_returns_all_items_in_order(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        client.post(f"/findings/{fid}/remediations", json={"recommendation": "First fix."})
        client.post(f"/findings/{fid}/remediations", json={"recommendation": "Second fix."})

        resp = client.get(f"/findings/{fid}/remediations")
        assert resp.status_code == 200
        items = resp.json()["items"]
        assert len(items) == 2
        assert items[0]["recommendation"] == "First fix."
        assert items[1]["recommendation"] == "Second fix."

    def test_total_matches_item_count(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        for i in range(3):
            client.post(f"/findings/{fid}/remediations", json={"recommendation": f"Fix {i}."})
        data = client.get(f"/findings/{fid}/remediations").json()
        assert data["total"] == 3
        assert len(data["items"]) == 3

    def test_nonexistent_finding_returns_404(self, lifecycle_client) -> None:
        client, _ = lifecycle_client
        assert client.get("/findings/99999/remediations").status_code == 404

    def test_remediation_fields_complete(self, lifecycle_client) -> None:
        client, engine = lifecycle_client
        fid = _make_finding(engine)
        client.post(
            f"/findings/{fid}/remediations",
            json={"recommendation": "Complete fields check.", "notes": "Note here."},
        )
        item = client.get(f"/findings/{fid}/remediations").json()["items"][0]
        assert item["finding_id"] == fid
        assert item["recommendation"] == "Complete fields check."
        assert item["notes"] == "Note here."
        assert item["verification_status"] == "pending"
        assert "id" in item
        assert "created_at" in item


# ---------------------------------------------------------------------------
# Authorization: 401 without token
# ---------------------------------------------------------------------------


class TestLifecycleAuthRequired:
    """Every new lifecycle endpoint must reject unauthenticated requests with 401."""

    def test_patch_finding_requires_auth(self, auth_client) -> None:
        # An unauthenticated request (no Authorization header) must return 401.
        client, _, _ = auth_client
        resp = client.patch("/findings/1", json={"status": "confirmed"})
        assert resp.status_code == 401

    def test_post_remediation_requires_auth(self, auth_client) -> None:
        client, _, _ = auth_client
        resp = client.post("/findings/1/remediations", json={"recommendation": "Fix."})
        assert resp.status_code == 401

    def test_get_remediations_requires_auth(self, auth_client) -> None:
        client, _, _ = auth_client
        resp = client.get("/findings/1/remediations")
        assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Authorization: 404 for cross-user access
# ---------------------------------------------------------------------------


class TestLifecycleCrossUserIsolation:
    """Bob must not be able to update or list remediations for Alice's findings."""

    def _alice_finding(self, client, alice, tmp_path_engine) -> int:
        """Create a project/api/scan/finding owned by alice and return finding id."""
        resp = client.post("/projects", json={"name": "Alice Project"}, headers=alice)
        assert resp.status_code == 201
        project_id = resp.json()["id"]
        resp = client.post(
            f"/projects/{project_id}/apis",
            json={"name": "Alice API", "base_url": "http://127.0.0.1:8101"},
            headers=alice,
        )
        assert resp.status_code == 201
        api_id = resp.json()["id"]

        with tmp_path_engine as db:
            endpoint = Endpoint(api_id=api_id, path="/vuln", method="GET", source="spec")
            db.add(endpoint)
            db.flush()
            scan = Scan(
                api_id=api_id,
                status="completed",
                configuration={"detectors": ["misconfiguration"]},
            )
            db.add(scan)
            db.flush()
            finding = Finding(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                category="misconfiguration",
                severity="low",
                confidence=Decimal("60.00"),
                dedupe_key=f"cross-user-{api_id}",
            )
            db.add(finding)
            db.commit()
            return finding.id

    def test_bob_cannot_patch_alices_finding(self, auth_client, tmp_path) -> None:
        client, alice, bob = auth_client
        engine = get_engine(f"sqlite:///{tmp_path / 'auth-lifecycle.db'}")
        with Session(engine) as db:
            # Retrieve alice's project/api so we can seed a finding.
            user_alice = db.query(User).filter_by(email="alice@example.test").first()
            assert user_alice is not None
            project = Project(name="Alice P", owner_id=user_alice.id)
            db.add(project)
            db.flush()
            api = Api(
                project_id=project.id, name="Alice API", base_url="http://127.0.0.1:8101"
            )
            db.add(api)
            db.flush()
            endpoint = Endpoint(api_id=api.id, path="/probe", method="GET", source="spec")
            db.add(endpoint)
            db.flush()
            scan = Scan(
                api_id=api.id,
                status="completed",
                configuration={"detectors": ["misconfiguration"]},
            )
            db.add(scan)
            db.flush()
            finding = Finding(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                category="misconfiguration",
                severity="low",
                confidence=Decimal("60.00"),
                dedupe_key=f"bob-cant-patch-{api.id}",
            )
            db.add(finding)
            db.commit()
            finding_id = finding.id

        assert (
            client.patch(
                f"/findings/{finding_id}", json={"status": "confirmed"}, headers=bob
            ).status_code
            == 404
        )
        assert (
            client.patch(
                f"/findings/{finding_id}", json={"status": "confirmed"}, headers=alice
            ).status_code
            == 200
        )

    def test_bob_cannot_post_remediation_on_alices_finding(
        self, auth_client, tmp_path
    ) -> None:
        client, alice, bob = auth_client
        engine = get_engine(f"sqlite:///{tmp_path / 'auth-lifecycle.db'}")
        with Session(engine) as db:
            user_alice = db.query(User).filter_by(email="alice@example.test").first()
            project = Project(name="Alice P2", owner_id=user_alice.id)
            db.add(project)
            db.flush()
            api = Api(
                project_id=project.id, name="Alice API2", base_url="http://127.0.0.1:8101"
            )
            db.add(api)
            db.flush()
            endpoint = Endpoint(api_id=api.id, path="/secret", method="POST", source="spec")
            db.add(endpoint)
            db.flush()
            scan = Scan(
                api_id=api.id,
                status="completed",
                configuration={"detectors": ["misconfiguration"]},
            )
            db.add(scan)
            db.flush()
            finding = Finding(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                category="misconfiguration",
                severity="medium",
                confidence=Decimal("70.00"),
                dedupe_key=f"bob-remediation-{api.id}",
            )
            db.add(finding)
            db.commit()
            finding_id = finding.id

        assert (
            client.post(
                f"/findings/{finding_id}/remediations",
                json={"recommendation": "Bob tries to add this."},
                headers=bob,
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"/findings/{finding_id}/remediations",
                json={"recommendation": "Alice's legitimate fix."},
                headers=alice,
            ).status_code
            == 201
        )

    def test_bob_cannot_list_alices_remediations(self, auth_client, tmp_path) -> None:
        client, alice, bob = auth_client
        engine = get_engine(f"sqlite:///{tmp_path / 'auth-lifecycle.db'}")
        with Session(engine) as db:
            user_alice = db.query(User).filter_by(email="alice@example.test").first()
            project = Project(name="Alice P3", owner_id=user_alice.id)
            db.add(project)
            db.flush()
            api = Api(
                project_id=project.id, name="Alice API3", base_url="http://127.0.0.1:8101"
            )
            db.add(api)
            db.flush()
            endpoint = Endpoint(api_id=api.id, path="/list", method="GET", source="spec")
            db.add(endpoint)
            db.flush()
            scan = Scan(
                api_id=api.id,
                status="completed",
                configuration={"detectors": ["misconfiguration"]},
            )
            db.add(scan)
            db.flush()
            finding = Finding(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                category="misconfiguration",
                severity="low",
                confidence=Decimal("55.00"),
                dedupe_key=f"bob-list-{api.id}",
            )
            db.add(finding)
            db.commit()
            finding_id = finding.id

        assert (
            client.get(f"/findings/{finding_id}/remediations", headers=bob).status_code == 404
        )
        assert (
            client.get(f"/findings/{finding_id}/remediations", headers=alice).status_code
            == 200
        )


# ---------------------------------------------------------------------------
# Migration 0010: preserves existing remediation rows on upgrade
# ---------------------------------------------------------------------------


def _alembic_config() -> Config:
    backend_dir = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    return cfg


def test_migration_0010_preserves_existing_remediation_rows(tmp_path, monkeypatch) -> None:
    """Upgrading from 0009 to 0010 must backfill created_at/updated_at and keep
    existing rows intact (notes=NULL, verification_status preserved)."""
    database_url = f"sqlite:///{(tmp_path / 'migration-0010.db').as_posix()}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    cfg = _alembic_config()
    command.upgrade(cfg, "0009_user_auth_foundation")

    engine = get_engine(database_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users (id, email, role, password_hash) "
                "VALUES (1, 'mig@example.test', 'analyst', 'hash')"
            )
        )
        conn.execute(
            text("INSERT INTO projects (id, name, owner_id) VALUES (1, 'MigProject', 1)")
        )
        conn.execute(
            text("INSERT INTO apis (id, project_id, name) VALUES (1, 1, 'MigAPI')")
        )
        conn.execute(
            text(
                "INSERT INTO endpoints (id, api_id, path, method, source) "
                "VALUES (1, 1, '/mig', 'GET', 'spec')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO scans "
                "(id, api_id, status, configuration, detector_results) "
                "VALUES (1, 1, 'completed', :cfg, :dr)"
            ),
            {"cfg": json.dumps({}), "dr": json.dumps([])},
        )
        conn.execute(
            text(
                "INSERT INTO findings "
                "(id, scan_id, endpoint_id, category, severity, confidence, status) "
                "VALUES (1, 1, 1, 'misconfiguration', 'medium', 75, 'open')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO remediation "
                "(id, finding_id, recommendation, verification_status) "
                "VALUES (1, 1, 'Legacy recommendation.', 'pending')"
            )
        )

    command.upgrade(cfg, "0010_remediation_audit_fields")

    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT id, recommendation, verification_status, notes, "
                "created_at, updated_at FROM remediation"
            )
        ).mappings().all()

    assert len(rows) == 1, "existing remediation row must survive the upgrade"
    row = rows[0]
    assert row["id"] == 1
    assert row["recommendation"] == "Legacy recommendation."
    assert row["verification_status"] == "pending"
    assert row["notes"] is None, "notes must be NULL for legacy row"
    assert row["created_at"] is not None, "created_at must be backfilled"
    assert row["updated_at"] is not None, "updated_at must be backfilled"


def test_migration_0010_new_columns_present_on_fresh_upgrade(tmp_path, monkeypatch) -> None:
    """A fresh upgrade to head must include notes, created_at, updated_at on remediation."""
    from sqlalchemy import inspect as sa_inspect

    database_url = f"sqlite:///{(tmp_path / 'fresh-0010.db').as_posix()}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    command.upgrade(_alembic_config(), "head")

    engine = get_engine(database_url)
    columns = {col["name"] for col in sa_inspect(engine).get_columns("remediation")}
    assert {"notes", "created_at", "updated_at"} <= columns
