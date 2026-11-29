from __future__ import annotations

import csv
import io
import json
import re
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.detectors.sanitiser import sanitise_body
from app.models import Api, Endpoint, Finding, Project, Remediation, Scan, ScanHistory, User
from app.risk_scoring import (
    aggregate_finding_risk,
    get_issue_risk_factors,
    summarize_detector_coverage,
)
from app.routers.schemas import (
    EvidenceRead,
    FindingEndpointRead,
    FindingListResponse,
    FindingRead,
    FindingStatusUpdate,
    RemediationCreate,
    RemediationListResponse,
    RemediationRead,
    ScanCreate,
    ScanHistoryListResponse,
    ScanListResponse,
    ScanRead,
    ScanReportApiRead,
    ScanReportFindingRead,
    ScanReportRead,
    ScanReportRemediationRead,
    ScanReportScanRead,
    ScanSummaryRead,
    SeverityCounts,
)
from app.scan_runner import (
    cancel_scan,
    discard_runtime_config,
    register_runtime_config,
    submit_scan,
    validate_scan_inventory,
)
from app.security.dependencies import get_current_user

router = APIRouter(tags=["scans"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]
_REPORT_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|credential)\b"
    r"\s*([:=]\s*|\bis\b\s*)[^\s,;]+"
)


def _get_api_owned_by(db: Session, api_id: int, user_id: int) -> Api:
    """Load an API, returning 404 if missing or its project is not owned by user_id."""
    api = db.get(Api, api_id)
    if api is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="api not found")
    project = db.get(Project, api.project_id)
    if project is None or project.owner_id != user_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="api not found")
    return api


def _get_scan_owned_by(db: Session, scan_id: int, user_id: int) -> Scan:
    """Load a scan, returning 404 if missing or its api → project is not owned by user_id."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan not found")
    api = db.get(Api, scan.api_id)
    project = db.get(Project, api.project_id) if api is not None else None
    if api is None or project is None or project.owner_id != user_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan not found")
    return scan


def _finding_response(finding: Finding) -> FindingRead:
    """Serialize a finding with defense-in-depth evidence sanitisation."""

    endpoint = (
        FindingEndpointRead.model_validate(finding.endpoint)
        if finding.endpoint is not None and finding.endpoint.api_id == finding.scan.api_id
        else None
    )
    evidence = [
        EvidenceRead(
            id=item.id,
            finding_id=item.finding_id,
            request=sanitise_body(item.request),
            response=sanitise_body(item.response),
            context=sanitise_body(item.context),
            timestamp=item.timestamp,
        )
        for item in finding.evidence
    ]
    return FindingRead(
        id=finding.id,
        scan_id=finding.scan_id,
        endpoint_id=finding.endpoint_id if endpoint is not None else None,
        endpoint=endpoint,
        category=finding.category,
        issue_code=finding.issue_code,
        severity=finding.severity,
        confidence=float(finding.confidence),
        impact=float(finding.impact) if finding.impact is not None else None,
        exploitability=(
            float(finding.exploitability) if finding.exploitability is not None else None
        ),
        risk_score=float(finding.risk_score) if finding.risk_score is not None else None,
        risk_severity=finding.risk_severity,
        scoring_version=finding.scoring_version,
        status=finding.status,
        created_at=finding.created_at,
        evidence=evidence,
    )


def _scan_findings(db: Session, scan_id: int) -> list[Finding]:
    return list(
        db.scalars(
            select(Finding)
            .options(
                selectinload(Finding.scan),
                selectinload(Finding.endpoint),
                selectinload(Finding.evidence),
            )
            .where(Finding.scan_id == scan_id)
            .order_by(Finding.id)
        ).all()
    )


def _scan_summary(scan: Scan, findings: list[Finding]) -> ScanSummaryRead:
    configured = scan.configuration.get("detectors", []) if scan.configuration else []
    coverage = summarize_detector_coverage(configured, scan.detector_results or [])
    risk = aggregate_finding_risk(findings)
    scoring_complete = (
        scan.status == "completed"
        and scan.assessment_status == "complete"
        and not coverage.incomplete
        and not risk.has_unscored_findings
        and risk.scoring_versions <= {"1.0"}
        and scan.score is not None
    )
    assessment_complete = scoring_complete
    assessment_status = "complete" if assessment_complete else "incomplete"
    severity_counts = SeverityCounts(**risk.severity_counts)
    return ScanSummaryRead(
        scan_id=scan.id,
        status=scan.status,
        assessment_status=assessment_status,
        overall_risk_score=float(scan.score) if assessment_complete else None,
        scoring_version=scan.scoring_version,
        total_findings=len(findings),
        severity_counts=severity_counts,
        configured_detectors=len(coverage.configured),
        executed_detectors=len(coverage.executed),
        skipped_detectors=len(coverage.skipped),
        failed_detectors=len(coverage.failed),
        inconclusive_detectors=len(coverage.inconclusive),
        detector_coverage=coverage.coverage,
        assessment_complete=assessment_complete,
        assessment_incomplete=not assessment_complete,
    )


def _report_text(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = sanitise_body(value)
    return _REPORT_SECRET_RE.sub(r"\1\2[REDACTED]", cleaned)


def _scan_report(db: Session, scan: Scan) -> ScanReportRead:
    api = db.get(Api, scan.api_id)
    if api is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan not found")
    findings = list(
        db.scalars(
            select(Finding)
            .options(
                selectinload(Finding.endpoint),
                selectinload(Finding.remediation),
            )
            .where(Finding.scan_id == scan.id)
            .order_by(Finding.id)
        ).all()
    )
    coverage = summarize_detector_coverage(
        scan.configuration.get("detectors", []) if scan.configuration else [],
        scan.detector_results or [],
    )
    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }
    report_findings = []
    for finding in findings:
        severity = "informational" if finding.severity == "info" else finding.severity
        if severity in severity_counts:
            severity_counts[severity] += 1
        try:
            description = (
                get_issue_risk_factors(finding.issue_code).rationale
                if finding.issue_code
                else None
            )
        except ValueError:
            description = None
        endpoint = (
            FindingEndpointRead.model_validate(finding.endpoint)
            if finding.endpoint is not None and finding.endpoint.api_id == scan.api_id
            else None
        )
        report_findings.append(
            ScanReportFindingRead(
                id=finding.id,
                issue_code=_report_text(finding.issue_code),
                category=_report_text(finding.category) or finding.category,
                endpoint=(
                    FindingEndpointRead(
                        id=endpoint.id,
                        api_id=endpoint.api_id,
                        path=_report_text(endpoint.path) or endpoint.path,
                        method=_report_text(endpoint.method) or endpoint.method,
                    )
                    if endpoint is not None
                    else None
                ),
                severity=severity,
                status=finding.status,
                description=description,
                remediations=[
                    ScanReportRemediationRead(
                        recommendation=_report_text(item.recommendation) or "",
                        notes=_report_text(item.notes),
                        verification_status=item.verification_status,
                        created_at=item.created_at,
                    )
                    for item in sorted(
                        finding.remediation, key=lambda item: (item.created_at, item.id)
                    )
                ],
            )
        )
    return ScanReportRead(
        scan=ScanReportScanRead(
            id=scan.id,
            status="completed",
            completed_at=scan.completed_at,
        ),
        api=ScanReportApiRead(
            id=api.id,
            name=_report_text(api.name) or api.name,
        ),
        detectors_executed=list(coverage.executed),
        risk_summary=_scan_summary(scan, findings),
        severity_counts=SeverityCounts(**severity_counts),
        findings=report_findings,
    )


def _safe_csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("\t", "\r")) or text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return f"'{text}"
    return text


def _scan_report_csv(report: ScanReportRead) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\r\n")
    writer.writerow(
        [
            "scan_id",
            "api_id",
            "api_name",
            "scan_status",
            "completed_at",
            "overall_risk_score",
            "assessment_status",
            "detectors_executed",
            "severity_counts",
            "finding_id",
            "issue_code",
            "category",
            "endpoint_method",
            "endpoint_path",
            "severity",
            "status",
            "description",
            "remediations",
        ]
    )
    for finding in report.findings or [None]:
        remediations = [
            {
                "recommendation": item.recommendation,
                "notes": item.notes,
                "verification_status": item.verification_status,
                "created_at": item.created_at.isoformat(),
            }
            for item in finding.remediations
        ] if finding is not None else []
        endpoint = finding.endpoint if finding is not None else None
        writer.writerow(
            _safe_csv_cell(value)
            for value in [
                report.scan.id,
                report.api.id,
                report.api.name,
                report.scan.status,
                report.scan.completed_at.isoformat() if report.scan.completed_at else None,
                report.risk_summary.overall_risk_score,
                report.risk_summary.assessment_status,
                ";".join(report.detectors_executed),
                json.dumps(report.severity_counts.model_dump(), separators=(",", ":")),
                finding.id if finding is not None else None,
                finding.issue_code if finding is not None else None,
                finding.category if finding is not None else None,
                endpoint.method if endpoint else None,
                endpoint.path if endpoint else None,
                finding.severity if finding is not None else None,
                finding.status if finding is not None else None,
                finding.description if finding is not None else None,
                json.dumps(remediations, ensure_ascii=False),
            ]
        )
    return output.getvalue()


@router.post(
    "/apis/{api_id}/scans",
    response_model=ScanRead,
    status_code=status.HTTP_202_ACCEPTED,
)
def create_scan(
    api_id: int, payload: ScanCreate, db: DbSession, current_user: CurrentUser
) -> Scan:
    _get_api_owned_by(db, api_id, current_user.id)
    endpoints = list(
        db.scalars(select(Endpoint).where(Endpoint.api_id == api_id).order_by(Endpoint.id))
    )
    runtime_config = payload.runtime_config()
    validation_error = validate_scan_inventory(payload.detectors, runtime_config, endpoints)
    if validation_error:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=validation_error,
        )
    scan = Scan(api_id=api_id, configuration={"detectors": payload.detectors})
    db.add(scan)
    db.commit()
    db.refresh(scan)
    register_runtime_config(scan.id, runtime_config)
    if not submit_scan(scan.id):
        discard_runtime_config(scan.id)
        scan.status = "failed"
        scan.error_summary = "scan could not be scheduled"
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="scan already running")
    return scan


@router.get("/apis/{api_id}/scans", response_model=ScanListResponse)
def list_scans(
    api_id: int,
    db: DbSession,
    current_user: CurrentUser,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> ScanListResponse:
    _get_api_owned_by(db, api_id, current_user.id)
    condition = Scan.api_id == api_id
    total = db.scalar(select(func.count()).select_from(Scan).where(condition)) or 0
    items = list(
        db.scalars(select(Scan).where(condition).order_by(Scan.id).offset(offset).limit(limit)).all()
    )
    return ScanListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/scans/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: int, db: DbSession, current_user: CurrentUser) -> Scan:
    return _get_scan_owned_by(db, scan_id, current_user.id)


@router.post("/scans/{scan_id}/cancel", response_model=ScanRead)
def request_cancel(scan_id: int, db: DbSession, current_user: CurrentUser) -> Scan:
    _get_scan_owned_by(db, scan_id, current_user.id)
    scan = cancel_scan(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan not found")
    return scan


@router.get("/scans/{scan_id}/history", response_model=ScanHistoryListResponse)
def get_scan_history(
    scan_id: int, db: DbSession, current_user: CurrentUser
) -> ScanHistoryListResponse:
    _get_scan_owned_by(db, scan_id, current_user.id)
    items = list(
        db.scalars(
            select(ScanHistory)
            .where(ScanHistory.scan_id == scan_id)
            .order_by(ScanHistory.id)
        ).all()
    )
    return ScanHistoryListResponse(items=items)


@router.get("/scans/{scan_id}/findings", response_model=FindingListResponse)
def list_scan_findings(
    scan_id: int,
    db: DbSession,
    current_user: CurrentUser,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> FindingListResponse:
    _get_scan_owned_by(db, scan_id, current_user.id)
    condition = Finding.scan_id == scan_id
    total = db.scalar(select(func.count()).select_from(Finding).where(condition)) or 0
    findings = list(
        db.scalars(
            select(Finding)
            .options(
                selectinload(Finding.scan),
                selectinload(Finding.endpoint),
                selectinload(Finding.evidence),
            )
            .where(condition)
            .order_by(Finding.id)
            .offset(offset)
            .limit(limit)
        ).all()
    )
    return FindingListResponse(
        items=[_finding_response(finding) for finding in findings],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/findings/{finding_id}", response_model=FindingRead)
def get_finding(finding_id: int, db: DbSession, current_user: CurrentUser) -> FindingRead:
    finding = db.scalar(
        select(Finding)
        .options(
            selectinload(Finding.scan),
            selectinload(Finding.endpoint),
            selectinload(Finding.evidence),
        )
        .where(Finding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding not found")
    # Verify ownership through the full chain: Finding → Scan → Api → Project
    api = db.get(Api, finding.scan.api_id)
    project = db.get(Project, api.project_id) if api is not None else None
    if api is None or project is None or project.owner_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding not found")
    return _finding_response(finding)


@router.get("/scans/{scan_id}/summary", response_model=ScanSummaryRead)
def get_scan_summary(scan_id: int, db: DbSession, current_user: CurrentUser) -> ScanSummaryRead:
    scan = _get_scan_owned_by(db, scan_id, current_user.id)
    return _scan_summary(scan, _scan_findings(db, scan_id))


def _get_completed_scan_report(db: Session, scan_id: int, user_id: int) -> ScanReportRead:
    scan = _get_scan_owned_by(db, scan_id, user_id)
    if scan.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="scan report is available only for completed scans",
        )
    return _scan_report(db, scan)


@router.get("/scans/{scan_id}/report", response_model=ScanReportRead)
def get_scan_report(
    scan_id: int,
    db: DbSession,
    current_user: CurrentUser,
    response: Response,
) -> ScanReportRead:
    report = _get_completed_scan_report(db, scan_id, current_user.id)
    response.headers["Content-Disposition"] = f'attachment; filename="scan-report-{scan_id}.json"'
    return report


@router.get("/scans/{scan_id}/report.csv")
def download_scan_report_csv(
    scan_id: int, db: DbSession, current_user: CurrentUser
) -> Response:
    report = _get_completed_scan_report(db, scan_id, current_user.id)
    return Response(
        content=_scan_report_csv(report),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="scan-report-{scan_id}.csv"'},
    )


def _get_finding_owned_by(db: Session, finding_id: int, user_id: int) -> Finding:
    """Load a finding by ID, returning 404 if missing or not owned by user_id.

    Ownership traverses Finding → Scan → Api → Project.
    """
    finding = db.scalar(
        select(Finding)
        .options(
            selectinload(Finding.scan),
            selectinload(Finding.endpoint),
            selectinload(Finding.evidence),
        )
        .where(Finding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding not found")
    api = db.get(Api, finding.scan.api_id)
    project = db.get(Project, api.project_id) if api is not None else None
    if api is None or project is None or project.owner_id != user_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding not found")
    return finding


@router.patch("/findings/{finding_id}", response_model=FindingRead)
def update_finding_status(
    finding_id: int,
    payload: FindingStatusUpdate,
    db: DbSession,
    current_user: CurrentUser,
) -> FindingRead:
    """Update the lifecycle status of a single finding.

    Status applies to this finding only.  The same vulnerability detected in
    a later scan will appear as a new open finding.
    """
    finding = _get_finding_owned_by(db, finding_id, current_user.id)
    finding.status = payload.status
    db.commit()
    db.refresh(finding)
    return _finding_response(finding)


@router.post(
    "/findings/{finding_id}/remediations",
    response_model=RemediationRead,
    status_code=status.HTTP_201_CREATED,
)
def create_remediation(
    finding_id: int,
    payload: RemediationCreate,
    db: DbSession,
    current_user: CurrentUser,
) -> Remediation:
    """Create a remediation record for a finding.

    ``verification_status`` is always set to ``pending`` by the server
    regardless of any value submitted by the client.
    """
    _get_finding_owned_by(db, finding_id, current_user.id)
    remediation = Remediation(
        finding_id=finding_id,
        recommendation=payload.recommendation,
        notes=payload.notes,
        verification_status="pending",
    )
    db.add(remediation)
    db.commit()
    db.refresh(remediation)
    return remediation


@router.get("/findings/{finding_id}/remediations", response_model=RemediationListResponse)
def list_remediations(
    finding_id: int,
    db: DbSession,
    current_user: CurrentUser,
) -> RemediationListResponse:
    """List all remediation records for a finding, ordered by creation time."""
    _get_finding_owned_by(db, finding_id, current_user.id)
    items = list(
        db.scalars(
            select(Remediation)
            .where(Remediation.finding_id == finding_id)
            .order_by(Remediation.created_at, Remediation.id)
        ).all()
    )
    return RemediationListResponse(items=items, total=len(items))
