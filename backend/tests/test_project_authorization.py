"""Authorization regression tests for Milestone 7.4.

Verifies that:
- Missing or invalid authentication returns 401.
- Every protected route returns 404 (not 403) when the authenticated user
  does not own the requested resource.
- A client cannot assign a project to an arbitrary user via owner_id in the
  request body.

Coverage:
- Projects:         list, get, update, delete
- APIs:             create under foreign project, list, get, update, delete,
                    list endpoints, discovery import
- Scans:            create, list, get, cancel, history, findings, summary
- Finding detail
- Legacy discovery: import, traffic, diff
"""

from __future__ import annotations

import json

import pytest
from app.database import Base, get_db, get_engine
from app.main import app
from app.security.passwords import create_access_token
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

# ── Shared JWT signing secret (test-only) ────────────────────────────────────

_JWT_SECRET = "authorization-test-secret-at-least-32-bytes"
_JWT_MINUTES = 60


# ── Fixtures ──────────────────────────────────────────────────────────────────


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    """Return a TestClient plus helper callables for two distinct users.

    Uses real registration, login, and JWT token flows.  The fixture:
    - Creates a fresh SQLite database in a temp directory.
    - Overrides get_db so both the registration/login routes and the resource
      routes use the same temp database.
    - Patches jwt_secret and jwt_access_token_minutes in both
      app.routers.auth.get_settings and app.security.dependencies.get_settings
      so tokens issued and validated within the test share the same secret.
    - Registers two users (alice and bob) via the /auth/register endpoint.
    - Returns a TestClient and two auth-header dicts (one per user).

    The fixture does NOT override get_current_user; authentication goes through
    the real dependency so that the 401/404 boundary is fully exercised.
    """
    engine = get_engine(f"sqlite:///{tmp_path / 'auth.db'}")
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

    # Register alice and bob.
    for email, password in (
        ("alice@example.test", "alice-password-long-enough"),
        ("bob@example.test", "bob-password-long-enough"),
    ):
        resp = client.post("/auth/register", json={"email": email, "password": password})
        assert resp.status_code == 201, f"registration failed for {email}: {resp.text}"

    alice_resp = client.post(
        "/auth/login",
        json={"email": "alice@example.test", "password": "alice-password-long-enough"},
    )
    bob_resp = client.post(
        "/auth/login",
        json={"email": "bob@example.test", "password": "bob-password-long-enough"},
    )
    assert alice_resp.status_code == 200
    assert bob_resp.status_code == 200

    alice_headers = {"Authorization": f"Bearer {alice_resp.json()['access_token']}"}
    bob_headers = {"Authorization": f"Bearer {bob_resp.json()['access_token']}"}

    try:
        yield client, alice_headers, bob_headers
    finally:
        app.dependency_overrides.pop(get_db, None)


# ── Helpers ───────────────────────────────────────────────────────────────────


def _create_project(client: TestClient, headers: dict, name: str = "Test Project") -> dict:
    resp = client.post("/projects", json={"name": name}, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _create_api(
    client: TestClient,
    headers: dict,
    project_id: int,
    name: str = "Test API",
    base_url: str = "http://127.0.0.1:8101",
) -> dict:
    resp = client.post(
        f"/projects/{project_id}/apis",
        json={"name": name, "base_url": base_url},
        headers=headers,
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _seed_endpoint(client: TestClient, headers: dict, api_id: int) -> None:
    """Import a minimal OpenAPI spec to create one endpoint under api_id."""
    spec = json.dumps(
        {
            "openapi": "3.0.3",
            "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }
    )
    resp = client.post(
        f"/apis/{api_id}/discovery/import",
        json={"format": "openapi", "content": spec},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text


# ── 401: missing / invalid authentication ────────────────────────────────────


class TestUnauthenticated:
    """Every protected route must return 401 when no token is provided."""

    def test_projects_list_requires_auth(self, auth_client) -> None:
        client, _, _ = auth_client
        assert client.get("/projects").status_code == 401

    def test_project_get_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        assert client.get(f"/projects/{project['id']}").status_code == 401

    def test_project_create_requires_auth(self, auth_client) -> None:
        client, _, _ = auth_client
        assert client.post("/projects", json={"name": "No auth"}).status_code == 401

    def test_project_update_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        assert (
            client.patch(f"/projects/{project['id']}", json={"name": "new"}).status_code == 401
        )

    def test_project_delete_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        assert client.delete(f"/projects/{project['id']}").status_code == 401

    def test_api_create_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        assert (
            client.post(
                f"/projects/{project['id']}/apis", json={"name": "No auth"}
            ).status_code
            == 401
        )

    def test_api_list_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        assert client.get(f"/projects/{project['id']}/apis").status_code == 401

    def test_api_get_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.get(f"/apis/{api['id']}").status_code == 401

    def test_api_update_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.patch(f"/apis/{api['id']}", json={"name": "x"}).status_code == 401

    def test_api_delete_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.delete(f"/apis/{api['id']}").status_code == 401

    def test_api_endpoints_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.get(f"/apis/{api['id']}/endpoints").status_code == 401

    def test_api_discovery_import_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        spec = json.dumps({"openapi": "3.0.3", "paths": {}})
        assert (
            client.post(
                f"/apis/{api['id']}/discovery/import",
                json={"format": "openapi", "content": spec},
            ).status_code
            == 401
        )

    def test_scan_create_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.post(f"/apis/{api['id']}/scans", json={}).status_code == 401

    def test_scan_list_requires_auth(self, auth_client) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.get(f"/apis/{api['id']}/scans").status_code == 401

    def test_legacy_import_requires_auth(self, auth_client) -> None:
        client, _, _ = auth_client
        assert (
            client.post(
                "/discovery/import",
                json={"api_id": 1, "format": "openapi", "content": "{}"},
            ).status_code
            == 401
        )

    def test_legacy_traffic_requires_auth(self, auth_client) -> None:
        client, _, _ = auth_client
        assert (
            client.post(
                "/discovery/traffic",
                json={"api_id": 1, "observations": [{"method": "GET", "path": "/x"}]},
            ).status_code
            == 401
        )

    def test_legacy_diff_requires_auth(self, auth_client) -> None:
        client, _, _ = auth_client
        assert client.get("/discovery/diff/1").status_code == 401

    def test_scan_get_requires_auth(self, auth_client, tmp_path) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.get(f"/scans/{scan_id}").status_code == 401

    def test_scan_cancel_requires_auth(self, auth_client, tmp_path) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.post(f"/scans/{scan_id}/cancel").status_code == 401

    def test_scan_history_requires_auth(self, auth_client, tmp_path) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.get(f"/scans/{scan_id}/history").status_code == 401

    def test_scan_findings_requires_auth(self, auth_client, tmp_path) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.get(f"/scans/{scan_id}/findings").status_code == 401

    def test_finding_get_requires_auth(self, auth_client, tmp_path) -> None:
        from decimal import Decimal

        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        _seed_endpoint(client, alice, api["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Endpoint, Finding, Scan

            endpoint = db.query(Endpoint).filter_by(api_id=api["id"]).first()
            scan = Scan(api_id=api["id"], configuration={"detectors": ["bola"]})
            db.add(scan)
            db.flush()
            finding = Finding(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                category="bola",
                severity="high",
                confidence=Decimal("90.00"),
                dedupe_key=f"unauth-finding-{api['id']}",
            )
            db.add(finding)
            db.commit()
            finding_id = finding.id
        assert client.get(f"/findings/{finding_id}").status_code == 401

    def test_scan_summary_requires_auth(self, auth_client, tmp_path) -> None:
        client, alice, _ = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.get(f"/scans/{scan_id}/summary").status_code == 401

    def test_invalid_bearer_token_returns_401(self, auth_client) -> None:
        client, _, _ = auth_client
        assert (
            client.get(
                "/projects", headers={"Authorization": "Bearer not.a.valid.jwt"}
            ).status_code
            == 401
        )

    def test_expired_token_returns_401(self, auth_client) -> None:
        client, _, _ = auth_client
        expired = create_access_token(1, _JWT_SECRET, -1)
        assert (
            client.get(
                "/projects", headers={"Authorization": f"Bearer {expired}"}
            ).status_code
            == 401
        )


# ── 404: cross-user resource access ──────────────────────────────────────────


class TestCrossUserIsolation:
    """Bob must receive 404 on every resource owned by Alice."""

    # --- Projects ---

    def test_bob_cannot_get_alices_project(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice, "Alice Project")
        assert client.get(f"/projects/{project['id']}", headers=bob).status_code == 404

    def test_bob_cannot_update_alices_project(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        resp = client.patch(
            f"/projects/{project['id']}", json={"name": "Stolen"}, headers=bob
        )
        assert resp.status_code == 404

    def test_bob_cannot_delete_alices_project(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        assert client.delete(f"/projects/{project['id']}", headers=bob).status_code == 404
        # Confirm project still exists for alice.
        assert client.get(f"/projects/{project['id']}", headers=alice).status_code == 200

    def test_bob_cannot_create_api_under_alices_project(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        resp = client.post(
            f"/projects/{project['id']}/apis",
            json={"name": "Bob's API"},
            headers=bob,
        )
        assert resp.status_code == 404

    def test_bob_cannot_list_apis_in_alices_project(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        _create_api(client, alice, project["id"])
        assert client.get(f"/projects/{project['id']}/apis", headers=bob).status_code == 404

    # --- APIs ---

    def test_bob_cannot_get_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.get(f"/apis/{api['id']}", headers=bob).status_code == 404

    def test_bob_cannot_update_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert (
            client.patch(f"/apis/{api['id']}", json={"name": "Stolen"}, headers=bob).status_code
            == 404
        )

    def test_bob_cannot_delete_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.delete(f"/apis/{api['id']}", headers=bob).status_code == 404
        assert client.get(f"/apis/{api['id']}", headers=alice).status_code == 200

    def test_bob_cannot_list_endpoints_of_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.get(f"/apis/{api['id']}/endpoints", headers=bob).status_code == 404

    def test_bob_cannot_import_discovery_into_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        spec = json.dumps({"openapi": "3.0.3", "paths": {}})
        resp = client.post(
            f"/apis/{api['id']}/discovery/import",
            json={"format": "openapi", "content": spec},
            headers=bob,
        )
        assert resp.status_code == 404

    # --- Scans ---

    def test_bob_cannot_create_scan_on_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        _seed_endpoint(client, alice, api["id"])
        resp = client.post(f"/apis/{api['id']}/scans", json={}, headers=bob)
        assert resp.status_code == 404

    def test_bob_cannot_list_scans_on_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.get(f"/apis/{api['id']}/scans", headers=bob).status_code == 404

    def test_bob_cannot_get_alices_scan(self, auth_client, tmp_path) -> None:
        """Create a scan directly in DB and verify Bob cannot read it."""
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])

        # Insert a scan record directly (avoids needing a running executor).
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id

        assert client.get(f"/scans/{scan_id}", headers=bob).status_code == 404
        assert client.get(f"/scans/{scan_id}", headers=alice).status_code == 200

    def test_bob_cannot_cancel_alices_scan(self, auth_client, tmp_path) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.post(f"/scans/{scan_id}/cancel", headers=bob).status_code == 404

    def test_bob_cannot_read_history_of_alices_scan(self, auth_client, tmp_path) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.get(f"/scans/{scan_id}/history", headers=bob).status_code == 404

    def test_bob_cannot_list_findings_of_alices_scan(self, auth_client, tmp_path) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.get(f"/scans/{scan_id}/findings", headers=bob).status_code == 404

    def test_bob_cannot_get_summary_of_alices_scan(self, auth_client, tmp_path) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Scan

            scan = Scan(api_id=api["id"], configuration={"detectors": ["misconfiguration"]})
            db.add(scan)
            db.commit()
            scan_id = scan.id
        assert client.get(f"/scans/{scan_id}/summary", headers=bob).status_code == 404

    # --- Findings ---

    def test_bob_cannot_read_alices_finding(self, auth_client, tmp_path) -> None:
        from decimal import Decimal

        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        _seed_endpoint(client, alice, api["id"])

        with Session(get_engine(f"sqlite:///{tmp_path / 'auth.db'}")) as db:
            from app.models import Endpoint, Finding, Scan

            endpoint = db.query(Endpoint).filter_by(api_id=api["id"]).first()
            scan = Scan(api_id=api["id"], configuration={"detectors": ["bola"]})
            db.add(scan)
            db.flush()
            finding = Finding(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                category="bola",
                severity="high",
                confidence=Decimal("90.00"),
                dedupe_key=f"test-dedupe-{api['id']}",
            )
            db.add(finding)
            db.commit()
            finding_id = finding.id

        assert client.get(f"/findings/{finding_id}", headers=bob).status_code == 404
        assert client.get(f"/findings/{finding_id}", headers=alice).status_code == 200

    # --- Legacy discovery routes ---

    def test_bob_cannot_legacy_import_into_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        spec = json.dumps({"openapi": "3.0.3", "paths": {}})
        resp = client.post(
            "/discovery/import",
            json={"api_id": api["id"], "format": "openapi", "content": spec},
            headers=bob,
        )
        assert resp.status_code == 404

    def test_bob_cannot_legacy_traffic_into_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        resp = client.post(
            "/discovery/traffic",
            json={
                "api_id": api["id"],
                "observations": [{"method": "GET", "path": "/probe"}],
            },
            headers=bob,
        )
        assert resp.status_code == 404

    def test_bob_cannot_legacy_diff_alices_api(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice)
        api = _create_api(client, alice, project["id"])
        assert client.get(f"/discovery/diff/{api['id']}", headers=bob).status_code == 404


# ── Project list isolation ────────────────────────────────────────────────────


class TestProjectListIsolation:
    """list_projects must only return the authenticated user's own projects."""

    def test_alice_sees_only_her_own_projects(self, auth_client) -> None:
        client, alice, bob = auth_client
        _create_project(client, alice, "Alice P1")
        _create_project(client, alice, "Alice P2")
        _create_project(client, bob, "Bob P1")

        alice_list = client.get("/projects", headers=alice).json()
        bob_list = client.get("/projects", headers=bob).json()

        alice_names = {p["name"] for p in alice_list["items"]}
        bob_names = {p["name"] for p in bob_list["items"]}

        assert alice_names == {"Alice P1", "Alice P2"}
        assert bob_names == {"Bob P1"}
        # No cross-contamination.
        assert "Bob P1" not in alice_names
        assert "Alice P1" not in bob_names
        assert "Alice P2" not in bob_names


# ── Server-controlled owner_id ────────────────────────────────────────────────


class TestServerControlledOwnership:
    """The server must ignore any owner_id supplied in the project request body."""

    def test_owner_id_in_body_is_ignored(self, auth_client) -> None:
        """Posting owner_id=999 must not assign the project to user 999."""
        client, alice, _ = auth_client
        resp = client.post(
            "/projects",
            # ProjectCreate no longer accepts owner_id; Pydantic ignores
            # extra fields by default, so this tests end-to-end that the
            # server always uses the authenticated user's id.
            json={"name": "Ownership Test", "owner_id": 999},
            headers=alice,
        )
        assert resp.status_code == 201
        project = resp.json()
        # owner_id must be alice's id, not 999.
        assert project["owner_id"] != 999

    def test_alice_owns_project_after_creation(self, auth_client) -> None:
        client, alice, bob = auth_client
        project = _create_project(client, alice, "Ownership check")
        # Alice can read it.
        assert client.get(f"/projects/{project['id']}", headers=alice).status_code == 200
        # Bob cannot.
        assert client.get(f"/projects/{project['id']}", headers=bob).status_code == 404

    def test_project_creation_does_not_validate_absent_owner(self, auth_client) -> None:
        """Creating a project without owner_id in the body succeeds; server fills it in."""
        client, alice, _ = auth_client
        resp = client.post("/projects", json={"name": "No owner field"}, headers=alice)
        assert resp.status_code == 201
        assert "owner_id" in resp.json()
