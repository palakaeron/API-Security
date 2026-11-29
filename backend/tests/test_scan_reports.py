from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from app.database import Base, get_db, get_engine
from app.main import app
from app.models import Api, Endpoint, Evidence, Finding, Project, Remediation, Scan, User
from app.security.dependencies import get_current_user
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


@pytest.fixture
def reports_client(tmp_path):
    engine = get_engine(f"sqlite:///{tmp_path / 'scan-reports.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add_all(
            [
                User(id=1, email="report-owner@example.test", password_hash="hash"),
                User(id=2, email="other-owner@example.test", password_hash="hash"),
            ]
        )
        db.commit()
    active_user_id = {"value": 1}

    def override_db():
        with Session(engine) as db:
            yield db

    def override_current_user():
        with Session(engine) as db:
            return db.get(User, active_user_id["value"])

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = override_current_user
    try:
        yield TestClient(app), engine, active_user_id
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)


def _create_scan(
    engine,
    *,
    owner_id: int = 1,
    scan_status: str = "completed",
    with_findings: bool = True,
) -> int:
    with Session(engine) as db:
        project = Project(name="Reporting project", owner_id=owner_id)
        db.add(project)
        db.flush()
        api = Api(project_id=project.id, name="Reporting API", base_url="http://127.0.0.1:8101")
        db.add(api)
        db.flush()
        endpoint = Endpoint(api_id=api.id, path="/users", method="GET", source="spec")
        db.add(endpoint)
        db.flush()
        scan = Scan(
            api_id=api.id,
            status=scan_status,
            configuration={
                "detectors": ["bola", "bfla"],
                "detector_config": {"password": "do-not-export-config-secret"},
            },
            detector_results=[
                {
                    "detector": "bola",
                    "status": "executed",
                    "detail": "Bearer do-not-export-result-secret",
                },
                {"detector": "bfla", "status": "skipped"},
            ],
            score=Decimal("80.0") if scan_status == "completed" else None,
            scoring_version="1.0" if scan_status == "completed" else None,
            assessment_status="complete" if scan_status == "completed" else None,
            completed_at=datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
            if scan_status == "completed"
            else None,
        )
        db.add(scan)
        db.flush()
        if with_findings:
            finding = Finding(
                scan_id=scan.id,
                endpoint_id=endpoint.id,
                category="API1:2023 Broken Object Level Authorization",
                severity="high",
                confidence=Decimal("90"),
                issue_code="bola.cross_user_access",
                impact=Decimal("85"),
                exploitability=Decimal("80"),
                risk_score=Decimal("86"),
                risk_severity="high",
                scoring_version="1.0",
                status="resolved",
                finding_identity=f"report-finding-{scan.id}",
            )
            db.add(finding)
            db.flush()
            db.add(
                Evidence(
                    finding_id=finding.id,
                    request={"headers": {"Authorization": "Bearer evidence-secret"}},
                    response={"body": {"password": "evidence-password"}},
                    context={"token": "evidence-token"},
                )
            )
            db.add(
                Remediation(
                    finding_id=finding.id,
                    recommendation="Enforce object ownership before returning records.",
                    notes="Ticket SEC-42; password=remediation-secret",
                    verification_status="pending",
                )
            )
            legacy = Finding(
                scan_id=scan.id,
                endpoint_id=None,
                category="legacy finding",
                severity="info",
                confidence=Decimal("50"),
                status="open",
                dedupe_key=f"legacy-report-{scan.id}",
            )
            db.add(legacy)
        db.commit()
        return scan.id


def test_json_report_contains_scan_summary_findings_and_remediation(reports_client) -> None:
    client, engine, _ = reports_client
    scan_id = _create_scan(engine)

    response = client.get(f"/scans/{scan_id}/report")

    assert response.status_code == 200
    assert response.headers["content-disposition"] == (
        f'attachment; filename="scan-report-{scan_id}.json"'
    )
    report = response.json()
    assert report["scan"] == {
        "id": scan_id,
        "status": "completed",
        "completed_at": "2026-11-29T12:00:00",
    }
    assert report["api"] == {"id": report["api"]["id"], "name": "Reporting API"}
    assert report["detectors_executed"] == ["bola"]
    assert report["risk_summary"]["overall_risk_score"] is None
    assert report["risk_summary"]["assessment_status"] == "incomplete"
    assert report["severity_counts"] == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 0,
        "informational": 1,
    }
    finding = report["findings"][0]
    assert finding["issue_code"] == "bola.cross_user_access"
    assert finding["endpoint"]["path"] == "/users"
    assert finding["description"].startswith("Cross-user access exposes")
    assert finding["status"] == "resolved"
    assert finding["remediations"][0]["verification_status"] == "pending"
    assert finding["remediations"][0]["notes"] == "Ticket SEC-42; password=[REDACTED]"


def test_csv_report_includes_findings_and_escapes_formula_cells(reports_client) -> None:
    client, engine, _ = reports_client
    scan_id = _create_scan(engine)
    with Session(engine) as db:
        api = db.query(Api).one()
        api.name = "=HYPERLINK(\"https://example.test\",\"open\")"
        db.commit()

    response = client.get(f"/scans/{scan_id}/report.csv")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"] == (
        f'attachment; filename="scan-report-{scan_id}.csv"'
    )
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert len(rows) == 2
    assert rows[0]["issue_code"] == "bola.cross_user_access"
    assert rows[0]["endpoint_path"] == "/users"
    assert rows[0]["status"] == "resolved"
    assert json.loads(rows[0]["severity_counts"])["high"] == 1
    assert rows[0]["api_name"] == "'=HYPERLINK(\"https://example.test\",\"open\")"


def test_empty_report_returns_zero_counts_and_header_only_csv(reports_client) -> None:
    client, engine, _ = reports_client
    scan_id = _create_scan(engine, with_findings=False)

    report = client.get(f"/scans/{scan_id}/report")
    csv_response = client.get(f"/scans/{scan_id}/report.csv")

    assert report.status_code == 200
    assert report.json()["findings"] == []
    assert report.json()["risk_summary"]["total_findings"] == 0
    assert report.json()["severity_counts"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }
    rows = list(csv.DictReader(io.StringIO(csv_response.text)))
    assert len(rows) == 1
    assert rows[0]["scan_id"] == str(scan_id)
    assert rows[0]["finding_id"] == ""
    assert "finding_id" in csv_response.text.splitlines()[0]


def test_report_rejects_missing_and_incomplete_scans(reports_client) -> None:
    client, engine, _ = reports_client
    pending_scan_id = _create_scan(engine, scan_status="running")

    assert client.get("/scans/99999/report").status_code == 404
    assert client.get("/scans/99999/report.csv").status_code == 404
    assert client.get(f"/scans/{pending_scan_id}/report").status_code == 409
    assert client.get(f"/scans/{pending_scan_id}/report.csv").status_code == 409
    assert client.get("/scans/not-an-id/report").status_code == 422


def test_report_endpoints_enforce_authentication_and_scan_ownership(reports_client) -> None:
    client, engine, active_user_id = reports_client
    scan_id = _create_scan(engine, owner_id=2)
    auth_override = app.dependency_overrides.pop(get_current_user)
    try:
        assert client.get(f"/scans/{scan_id}/report").status_code == 401
        assert client.get(f"/scans/{scan_id}/report.csv").status_code == 401
    finally:
        app.dependency_overrides[get_current_user] = auth_override

    assert client.get(f"/scans/{scan_id}/report").status_code == 404
    assert client.get(f"/scans/{scan_id}/report.csv").status_code == 404
    active_user_id["value"] = 2
    assert client.get(f"/scans/{scan_id}/report").status_code == 200


def test_report_excludes_evidence_configuration_and_detector_details(reports_client) -> None:
    client, engine, _ = reports_client
    scan_id = _create_scan(engine)

    for path in (f"/scans/{scan_id}/report", f"/scans/{scan_id}/report.csv"):
        response = client.get(path)
        assert response.status_code == 200
        for secret in (
            "do-not-export-config-secret",
            "do-not-export-result-secret",
            "evidence-secret",
            "evidence-password",
            "evidence-token",
            "remediation-secret",
        ):
            assert secret not in response.text


def test_json_report_does_not_apply_csv_formula_escaping(reports_client) -> None:
    client, engine, _ = reports_client
    scan_id = _create_scan(engine)
    with Session(engine) as db:
        api = db.query(Api).one()
        api.name = "=HYPERLINK(\"https://example.test\",\"open\")"
        db.commit()

    report = client.get(f"/scans/{scan_id}/report").json()

    assert report["api"]["name"] == '=HYPERLINK("https://example.test","open")'

