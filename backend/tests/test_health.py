from app.main import app
from fastapi.testclient import TestClient


def test_health_endpoint() -> None:
    response = TestClient(app).get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "alive", "service": "api-security-backend"}


def test_health_endpoint_requires_no_authentication() -> None:
    """/health must be accessible without any Authorization header."""
    response = TestClient(app).get("/health")
    assert response.status_code == 200


def test_health_endpoint_ignores_invalid_token() -> None:
    """/health must succeed even when a malformed bearer token is supplied."""
    response = TestClient(app).get(
        "/health", headers={"Authorization": "Bearer not.a.valid.jwt"}
    )
    assert response.status_code == 200
