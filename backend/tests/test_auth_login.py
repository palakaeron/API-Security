from concurrent.futures import ThreadPoolExecutor

import jwt
import pytest
from app.database import Base, get_db, get_engine
from app.main import app
from app.models import User
from app.routers import auth
from app.security.login_throttle import (
    FAILED_LOGIN_LIMIT,
    FAILED_LOGIN_WINDOW_SECONDS,
    LoginAttemptLimiter,
)
from app.security.passwords import create_access_token, decode_access_token, hash_password
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


@pytest.fixture
def login_client(tmp_path, monkeypatch):
    engine = get_engine(f"sqlite:///{tmp_path / 'login.db'}")
    Base.metadata.create_all(engine)
    monkeypatch.setattr(auth, "login_attempt_limiter", LoginAttemptLimiter())

    def override_db():
        with Session(engine) as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    try:
        yield TestClient(app), engine
    finally:
        app.dependency_overrides.pop(get_db, None)


def _configure_signing(monkeypatch, secret: str, minutes: int = 5) -> None:
    monkeypatch.setattr(
        "app.routers.auth.get_settings",
        lambda: type("Settings", (), {"jwt_secret": secret, "jwt_access_token_minutes": minutes})(),
    )


def test_login_returns_signed_token(login_client, monkeypatch) -> None:
    client, engine = login_client
    secret = "test-signing-secret-with-at-least-32-bytes"
    _configure_signing(monkeypatch, secret)
    with Session(engine) as db:
        db.add(User(email="login@example.test", password_hash=hash_password("correct password")))
        db.commit()

    response = client.post(
        "/auth/login",
        json={"email": " LOGIN@example.test ", "password": "correct password"},
    )
    assert response.status_code == 200
    body = response.json()
    claims = decode_access_token(body["access_token"], secret)
    assert claims["sub"] == "1"
    assert "iat" in claims and "exp" in claims
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 300
    assert "password" not in body and "password_hash" not in body


@pytest.mark.parametrize(
    ("email", "password"),
    [("absent@example.test", "correct password"), ("known@example.test", "wrong password")],
)
def test_login_uses_generic_401(login_client, email, password) -> None:
    client, engine = login_client
    with Session(engine) as db:
        db.add(User(email="known@example.test", password_hash=hash_password("correct password")))
        db.commit()
    response = client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 401
    assert response.json()["detail"] == "invalid email or password"


def test_invalid_email_and_password_responses_are_indistinguishable(login_client) -> None:
    client, engine = login_client
    with Session(engine) as db:
        db.add(User(email="known@example.test", password_hash=hash_password("correct password")))
        db.commit()

    unknown_email = client.post(
        "/auth/login",
        json={"email": "absent@example.test", "password": "wrong password"},
    )
    wrong_password = client.post(
        "/auth/login",
        json={"email": "known@example.test", "password": "wrong password"},
    )
    assert unknown_email.status_code == wrong_password.status_code == 401
    assert unknown_email.json() == wrong_password.json()
    assert unknown_email.headers.get("www-authenticate") == wrong_password.headers.get(
        "www-authenticate"
    )


def test_failed_login_threshold_returns_retry_after(login_client, monkeypatch) -> None:
    client, engine = login_client
    verified_passwords = []

    def reject_password(password: str, password_hash: str) -> bool:
        verified_passwords.append((password, password_hash))
        return False

    monkeypatch.setattr(auth, "verify_password", reject_password)
    with Session(engine) as db:
        db.add(User(email="known@example.test", password_hash="opaque-hash"))
        db.commit()

    responses = [
        client.post(
            "/auth/login",
            json={"email": "known@example.test", "password": "wrong password"},
            headers={"X-Forwarded-For": "192.0.2.100"} if index == FAILED_LOGIN_LIMIT - 1 else {},
        )
        for index in range(FAILED_LOGIN_LIMIT)
    ]

    assert [response.status_code for response in responses] == [
        *([401] * (FAILED_LOGIN_LIMIT - 1)),
        429,
    ]
    assert len(verified_passwords) == FAILED_LOGIN_LIMIT
    assert responses[-1].json()["detail"] == "too many failed login attempts; try again later"
    retry_after = int(responses[-1].headers["Retry-After"])
    assert 1 <= retry_after <= FAILED_LOGIN_WINDOW_SECONDS

    blocked = client.post(
        "/auth/login",
        json={"email": "absent@example.test", "password": "wrong password"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0
    assert len(verified_passwords) == FAILED_LOGIN_LIMIT


def test_success_after_unblock_clears_remaining_failures(login_client, monkeypatch) -> None:
    client, engine = login_client
    now = [0.0]
    monkeypatch.setattr(
        auth,
        "login_attempt_limiter",
        LoginAttemptLimiter(window_seconds=10, clock=lambda: now[0]),
    )
    monkeypatch.setattr(
        auth,
        "verify_password",
        lambda password, password_hash: password == "correct password",
    )
    _configure_signing(monkeypatch, "test-signing-secret-with-at-least-32-bytes")
    with Session(engine) as db:
        db.add(User(email="known@example.test", password_hash="opaque-hash"))
        db.commit()

    for attempt in range(FAILED_LOGIN_LIMIT):
        now[0] = float(attempt)
        response = client.post(
            "/auth/login",
            json={"email": "known@example.test", "password": "wrong password"},
        )
        assert response.status_code == (429 if attempt == FAILED_LOGIN_LIMIT - 1 else 401)

    # The oldest failure has expired, so the client is no longer blocked;
    # four newer failures remain and the successful login must clear them.
    now[0] = 10.0
    successful = client.post(
        "/auth/login",
        json={"email": "known@example.test", "password": "correct password"},
    )
    assert successful.status_code == 200

    for attempt in range(FAILED_LOGIN_LIMIT):
        now[0] = 11.0 + attempt
        response = client.post(
            "/auth/login",
            json={"email": "known@example.test", "password": "wrong password"},
        )
        assert response.status_code == (429 if attempt == FAILED_LOGIN_LIMIT - 1 else 401)


def test_limiter_expires_attempts_after_window() -> None:
    now = [100.0]
    limiter = LoginAttemptLimiter(
        max_attempts=2,
        window_seconds=10,
        clock=lambda: now[0],
    )

    assert limiter.record_failure("192.0.2.1") == 0
    assert limiter.record_failure("192.0.2.1") == 10
    assert limiter.retry_after("192.0.2.1") == 10

    now[0] += 10
    assert limiter.retry_after("192.0.2.1") == 0


def test_limiter_memory_is_bounded() -> None:
    limiter = LoginAttemptLimiter(max_attempts=1, max_clients=2)

    for address in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
        limiter.record_failure(address)

    assert len(limiter._failures) == 2


def test_concurrent_failures_are_counted_atomically() -> None:
    limiter = LoginAttemptLimiter(max_attempts=5, window_seconds=60)

    with ThreadPoolExecutor(max_workers=16) as executor:
        retry_delays = list(executor.map(limiter.record_failure, ["192.0.2.1"] * 40))

    assert retry_delays.count(0) == 4
    assert sum(retry_after > 0 for retry_after in retry_delays) == 36
    assert len(limiter._failures["192.0.2.1"]) == 5


def test_token_decoder_rejects_expired_signature_and_malformed_tokens() -> None:
    secret = "test-signing-secret-with-at-least-32-bytes"
    expired = create_access_token(4, secret, -1)
    wrong_signature = create_access_token(4, "another-signing-secret-with-32-bytes", 5)
    for token, expected_error in (
        (expired, jwt.ExpiredSignatureError),
        (wrong_signature, jwt.InvalidSignatureError),
        ("not.a.jwt", jwt.DecodeError),
    ):
        with pytest.raises(expected_error):
            decode_access_token(token, secret)
