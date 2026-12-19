import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import sessionmaker

from app.config import Settings, get_settings
from app.core.encryption import ENCRYPTED_VALUE_PREFIX, decrypt_text, encrypt_text
from app.core.rate_limit import PersistentSlidingWindowRateLimiter
from app.core.security import create_access_token, decode_access_token, hash_password
from app.db.base import Base
from app.db.session import get_db
from app.main import create_application
from app.models.audit_log import AuditLog
from app.models.enums import InvestigationStatus, UserRole
from app.models.evidence import EvidenceRecord, IntegrityVerificationRecord
from app.models.investigation import Investigation
from app.models.osint_lookup import OsintLookup, OsintLookupResult, OsintRawResponse
from app.models.report import InvestigationReport
from app.models.security import RateLimitEntry, RevokedToken
from app.models.user import User
from app.services.evidence_hash import GENESIS_CHAIN_HASH, compute_chain_hash, compute_content_hash


def _create_user_and_token(client, db_session, full_name: str, email: str, role: UserRole):
    user = User(
        full_name=full_name,
        email=email,
        password_hash=hash_password("Password1234"),
        role=role.value,
        is_active=True,
        token_version=1,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)

    resp = client.post("/api/auth/login", json={"email": email, "password": "Password1234"})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    client.cookies.clear()
    return user, token, {"Authorization": f"Bearer {token}"}


def test_jwt_claims_logout_revocation_password_rotation_and_admin_invalidation(client, db_session):
    admin, _, admin_hdrs = _create_user_and_token(
        client, db_session, "Sec Admin", "sec-admin@example.com", UserRole.ADMIN
    )
    user, token1, hdrs1 = _create_user_and_token(
        client, db_session, "Sec Investigator", "sec-inv@example.com", UserRole.INVESTIGATOR
    )

    payload = decode_access_token(token1)
    assert payload.get("jti")
    assert payload.get("iss") == "tracesutra"
    assert payload.get("aud") == "tracesutra-api"
    assert payload.get("ver") == 1

    # Expired token fails
    expired_tok, _ = create_access_token(
        subject=str(user.id),
        role=user.role,
        expires_delta=timedelta(seconds=-5),
    )
    exp_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_tok}"})
    assert exp_res.status_code == 401
    assert exp_res.json()["error"]["code"] == "TOKEN_EXPIRED"

    # Second concurrent session token2 before logout
    login2 = client.post(
        "/api/auth/login", json={"email": "sec-inv@example.com", "password": "Password1234"}
    )
    token2 = login2.json()["access_token"]
    hdrs2 = {"Authorization": f"Bearer {token2}"}
    client.cookies.clear()

    # Logout invalidates token1 server-side immediately (even via Bearer header)
    lo = client.post("/api/auth/logout", headers=hdrs1)
    assert lo.status_code == 200
    assert client.get("/api/auth/me", headers=hdrs1).status_code == 401
    assert client.get("/api/auth/me", headers=hdrs1).json()["error"]["code"] == "TOKEN_REVOKED"

    # token2 still valid until password rotation
    assert client.get("/api/auth/me", headers=hdrs2).status_code == 200

    # Password change revokes token2 AND bumps token_version so token2 is invalidated
    login3 = client.post(
        "/api/auth/login", json={"email": "sec-inv@example.com", "password": "Password1234"}
    )
    token3 = login3.json()["access_token"]
    hdrs3 = {"Authorization": f"Bearer {token3}"}
    client.cookies.clear()

    cp = client.post(
        "/api/auth/change-password",
        json={"current_password": "Password1234", "new_password": "NewPassword5678"},
        headers=hdrs3,
    )
    assert cp.status_code == 200, cp.text
    assert client.get("/api/auth/me", headers=hdrs3).json()["error"]["code"] == "TOKEN_REVOKED"
    assert client.get("/api/auth/me", headers=hdrs2).json()["error"]["code"] == "TOKEN_REVOKED"

    # Old password fails; new password works
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "sec-inv@example.com", "password": "Password1234"},
        ).status_code
        == 401
    )
    login_new = client.post(
        "/api/auth/login",
        json={"email": "sec-inv@example.com", "password": "NewPassword5678"},
    )
    assert login_new.status_code == 200
    token4 = login_new.json()["access_token"]
    client.cookies.clear()

    # Admin deactivation bumps token_version -> token4 stays invalidated even if re-activated
    assert (
        client.patch(
            f"/api/users/{user.id}/status",
            json={"is_active": False},
            headers=admin_hdrs,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/users/{user.id}/status",
            json={"is_active": True},
            headers=admin_hdrs,
        ).status_code
        == 200
    )
    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {token4}"}).json()["error"][
            "code"
        ]
        == "TOKEN_REVOKED"
    )
    assert admin.id != user.id


def test_field_encryption_at_rest_safe_missing_key_and_production_validation(
    client, db_session, monkeypatch
):
    fernet_key = Fernet.generate_key().decode("ascii")
    settings = get_settings()
    monkeypatch.setattr(settings, "field_encryption_key", fernet_key)
    monkeypatch.setattr(settings, "field_encryption_required", True)

    cipher = encrypt_text("sensitive-upstream-payload-secret")
    assert cipher.startswith(ENCRYPTED_VALUE_PREFIX)
    assert "sensitive-upstream-payload-secret" not in cipher
    assert decrypt_text(cipher) == "sensitive-upstream-payload-secret"
    # Legacy plaintext continues working
    assert decrypt_text("legacy-plaintext-row") == "legacy-plaintext-row"

    # End-to-end report analyst_notes encryption + decrypted API/export retrieval
    owner, _, owner_hdrs = _create_user_and_token(
        client, db_session, "Enc Owner", "enc-owner@example.com", UserRole.INVESTIGATOR
    )
    c_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Encryption QA Case",
            "case_description": "Verify sensitive report analyst_notes and raw OSINT encryption.",
            "case_reference": "ENC-CASE-01",
            "investigation_purpose": "Authorized Phase F field encryption verification.",
        },
        headers=owner_hdrs,
    ).json()["id"]

    secret_note = "CONFIDENTIAL_CASE_NOTE_987654"
    rpt = client.post(
        f"/api/investigations/{c_id}/reports",
        json={"title": "Encrypted Notes Report", "analyst_notes": secret_note},
        headers=owner_hdrs,
    )
    assert rpt.status_code == 201, rpt.text
    assert rpt.json()["analyst_notes"] == secret_note

    # Verify persisted DB column is encrypted ciphertext
    db_row = db_session.get(InvestigationReport, rpt.json()["id"])
    assert db_row.analyst_notes.startswith(ENCRYPTED_VALUE_PREFIX)
    assert secret_note not in db_row.analyst_notes

    # Export JSON returns decrypted notes cleanly
    exp = client.get(
        f"/api/investigations/{c_id}/reports/{db_row.id}/export?format=json",
        headers=owner_hdrs,
    )
    assert exp.status_code == 200
    assert exp.json()["analyst_notes"] == secret_note

    # Missing key fails safely without leaking key or traceback
    monkeypatch.setattr(settings, "field_encryption_key", "")
    missing_res = client.get(
        f"/api/investigations/{c_id}/reports/{db_row.id}",
        headers=owner_hdrs,
    )
    assert missing_res.status_code == 503
    assert missing_res.json()["error"]["code"] == "ENCRYPTION_KEY_MISSING"
    assert ENCRYPTED_VALUE_PREFIX not in missing_res.text

    # Production settings validation rejects unsafe defaults
    unsafe_prod = Settings(
        APP_ENV="production",
        DEBUG=True,
        SECRET_KEY="dev-only-change-before-production",
        ALLOWED_HOSTS="*",
    )
    with pytest.raises(ValueError):
        unsafe_prod.validate_production_readiness()

    valid_prod = Settings(
        APP_ENV="production",
        DEBUG=False,
        SECRET_KEY="A" * 48,
        FRONTEND_ORIGIN="https://tracesutra.example.org",
        ALLOWED_HOSTS="api.tracesutra.example.org",
        FIELD_ENCRYPTION_KEY=fernet_key,
        FIELD_ENCRYPTION_REQUIRED=True,
    )
    valid_prod.validate_production_readiness()


def test_persistent_rate_limiting_survives_restart_and_returns_retry_after(tmp_path):
    db_file = tmp_path / "ratelimit_restart.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    limiter1 = PersistentSlidingWindowRateLimiter(namespace="auth:")
    with SessionFactory() as db1:
        limiter1.check(key="login:10.0.0.1", max_attempts=2, window_seconds=60, db=db1)
        limiter1.check(key="login:10.0.0.1", max_attempts=2, window_seconds=60, db=db1)

    # Simulate process restart with a completely new limiter instance & new DB session
    limiter2 = PersistentSlidingWindowRateLimiter(namespace="auth:")
    with SessionFactory() as db2:
        with pytest.raises(Exception) as exc_info:
            limiter2.check(key="login:10.0.0.1", max_attempts=2, window_seconds=60, db=db2)
        exc = exc_info.value
        assert exc.status_code == 429
        assert exc.code == "RATE_LIMIT_EXCEEDED"
        assert int(exc.headers["Retry-After"]) >= 1

    engine.dispose()


def test_retention_preview_execute_protection_and_rbac(client, db_session):
    admin, _, admin_hdrs = _create_user_and_token(
        client, db_session, "Ret Admin", "ret-admin@example.com", UserRole.ADMIN
    )
    inv, _, inv_hdrs = _create_user_and_token(
        client, db_session, "Ret Inv", "ret-inv@example.com", UserRole.INVESTIGATOR
    )
    _, _, viewer_hdrs = _create_user_and_token(
        client, db_session, "Ret Viewer", "ret-viewer@example.com", UserRole.VIEWER
    )

    # Non-admins forbidden
    assert client.get("/api/retention/policy", headers=inv_hdrs).status_code == 403
    assert client.get("/api/retention/policy", headers=viewer_hdrs).status_code == 403
    assert (
        client.post(
            "/api/retention/preview",
            json={"confirm_purge": False},
            headers=inv_hdrs,
        ).status_code
        == 403
    )

    old_ts = datetime.now(timezone.utc) - timedelta(days=400)
    # 1. Expired revoked token + stale rate-limit hit
    db_session.add(
        RevokedToken(
            jti="expired-jti-1",
            user_id=inv.id,
            reason="logout",
            expires_at=datetime.now(timezone.utc) - timedelta(days=20),
            revoked_at=old_ts,
        )
    )
    db_session.add(RateLimitEntry(bucket_key="auth:login:1.2.3.4", created_at=old_ts))

    # 2. Old ARCHIVED empty case (eligible) + old ARCHIVED case WITH EvidenceRecord (strictly protected!)
    empty_arch = Investigation(
        case_title="Old Empty Archived Case",
        case_description="Empty archived case eligible for retention cleanup.",
        case_reference="RET-EMPTY-1",
        investigation_purpose="Retention cleanup test case",
        status=InvestigationStatus.ARCHIVED.value,
        created_by=inv.id,
        created_at=old_ts,
        updated_at=old_ts,
    )
    protected_arch = Investigation(
        case_title="Protected Forensic Archived Case",
        case_description="Archived case retaining forensic evidence ledger records.",
        case_reference="RET-PROT-2",
        investigation_purpose="Retention protection test case",
        status=InvestigationStatus.ARCHIVED.value,
        created_by=inv.id,
        created_at=old_ts,
        updated_at=old_ts,
    )
    db_session.add_all([empty_arch, protected_arch])
    db_session.commit()
    db_session.refresh(protected_arch)

    payload = {"lookup_status": "SUCCESS", "indicator": "prot.example", "data": {}}
    ch = compute_content_hash(
        investigation_id=protected_arch.id,
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://prot.example",
        original_indicator="prot.example",
        normalized_data=payload,
        collected_at_utc=old_ts,
        created_by=inv.id,
    )
    ev = EvidenceRecord(
        investigation_id=protected_arch.id,
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://prot.example",
        original_indicator="prot.example",
        normalized_data=payload,
        collected_at_utc=old_ts,
        created_by=inv.id,
        content_hash=ch,
        previous_chain_hash=GENESIS_CHAIN_HASH,
        chain_hash=GENESIS_CHAIN_HASH,
    )
    db_session.add(ev)
    db_session.flush()
    ev.chain_hash = compute_chain_hash(
        investigation_id=protected_arch.id,
        evidence_id=ev.id,
        content_hash=ch,
        previous_chain_hash=GENESIS_CHAIN_HASH,
    )
    db_session.add(
        IntegrityVerificationRecord(
            investigation_id=protected_arch.id,
            verified_by=admin.id,
            verification_status="INTACT",
            verification_summary="Verified intact",
            verified_at_utc=old_ts,
        )
    )
    db_session.commit()

    # Dry-run preview
    prev = client.post(
        "/api/retention/preview",
        json={
            "archived_case_days": 30,
            "revoked_tokens_days": 1,
            "rate_limit_days": 1,
            "delete_empty_archived_cases": True,
        },
        headers=admin_hdrs,
    )
    assert prev.status_code == 200, prev.text
    p_data = prev.json()
    assert p_data["expired_revoked_tokens_eligible"] >= 1
    assert p_data["stale_rate_limit_entries_eligible"] >= 1
    assert p_data["empty_archived_cases_eligible"] == 1
    assert p_data["protected_evidence_records_count"] >= 1
    assert any(c["case_reference"] == "RET-PROT-2" for c in p_data["skipped_protected_cases"])

    # Execute without confirm_purge=True rejected
    assert (
        client.post(
            "/api/retention/execute",
            json={"delete_empty_archived_cases": True, "confirm_purge": False},
            headers=admin_hdrs,
        ).status_code
        == 400
    )

    # Authorized execute deletes empty archived case + operational rows, preserves evidence/integrity/audit
    exe = client.post(
        "/api/retention/execute",
        json={
            "archived_case_days": 30,
            "revoked_tokens_days": 1,
            "rate_limit_days": 1,
            "delete_empty_archived_cases": True,
            "confirm_purge": True,
        },
        headers=admin_hdrs,
    )
    assert exe.status_code == 200, exe.text
    e_data = exe.json()
    assert e_data["deleted_revoked_tokens"] >= 1
    assert e_data["deleted_rate_limit_entries"] >= 1
    assert e_data["deleted_empty_archived_cases"] == 1
    assert e_data["audit_log_id"] is not None
    assert db_session.get(Investigation, protected_arch.id) is not None
    assert db_session.get(EvidenceRecord, ev.id) is not None


def test_security_headers_cors_request_size_limit_and_alembic_phase_f(client, tmp_path):
    # Security headers & auth Cache-Control
    health = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert health.status_code == 200
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert health.headers["Permissions-Policy"] == "geolocation=(), microphone=(), camera=()"
    assert health.headers["Access-Control-Allow-Origin"] == "http://localhost:5173"

    auth_probe = client.get("/api/auth/me")
    assert auth_probe.status_code == 401
    assert auth_probe.headers.get("Cache-Control") == "no-store"

    # Untrusted origin omitted from ACAO
    evil_cors = client.get("/api/health", headers={"Origin": "https://untrusted.example"})
    assert "Access-Control-Allow-Origin" not in evil_cors.headers

    # Oversized Content-Length blocked with 413
    oversize = client.post(
        "/api/auth/login",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(get_settings().max_request_body_bytes + 512),
        },
    )
    assert oversize.status_code == 413
    assert oversize.json()["error"]["code"] == "REQUEST_TOO_LARGE"

    # Alembic 0004_phase_f upgrade -> downgrade -> upgrade on isolated DB preserving user row
    db_file = tmp_path / "alembic_phase_f.db"
    cfg_path = Path(__file__).resolve().parents[1] / "alembic.ini"
    alembic_cfg = Config(str(cfg_path))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(alembic_cfg, "0003_phase_c")
    eng = create_engine(f"sqlite:///{db_file}", future=True)
    with eng.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users (full_name, email, password_hash, role, is_active, created_at, updated_at) "
                "VALUES ('Mig User', 'mig@example.com', 'hash', 'INVESTIGATOR', 1, '2026-12-19T00:00:00Z', '2026-12-19T00:00:00Z')"
            )
        )

    command.upgrade(alembic_cfg, "head")
    insp = inspect(eng)
    assert "revoked_tokens" in insp.get_table_names()
    assert "rate_limit_entries" in insp.get_table_names()
    assert any(c["name"] == "token_version" for c in insp.get_columns("users"))

    with eng.connect() as conn:
        ver = conn.execute(text("SELECT token_version FROM users WHERE email='mig@example.com'")).scalar_one()
        assert ver == 1

    command.downgrade(alembic_cfg, "0003_phase_c")
    insp2 = inspect(eng)
    assert "revoked_tokens" not in insp2.get_table_names()
    assert "rate_limit_entries" not in insp2.get_table_names()

    command.upgrade(alembic_cfg, "head")
    eng.dispose()
