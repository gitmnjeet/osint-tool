from datetime import timedelta

from sqlalchemy import select

from app.config import get_settings
from app.core.security import create_access_token, hash_password
from app.models.audit_log import AuditLog
from app.models.enums import InvestigationStatus, MemberPermission, UserRole
from app.models.investigation import Investigation
from app.models.user import User


def _register_and_login(client, full_name: str, email: str, password: str) -> tuple[dict, str]:
    reg = client.post(
        "/api/auth/register",
        json={"full_name": full_name, "email": email, "password": password},
    )
    assert reg.status_code == 201, reg.text
    login = client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200, login.text
    data = login.json()
    return data["user"], data["access_token"]


def _create_admin(db_session, email: str = "admin@example.com") -> User:
    admin = User(
        full_name="Bootstrap Admin",
        email=email,
        password_hash=hash_password("AdminPass12345"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def test_successful_registration_and_password_hashing(client, db_session) -> None:
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "Aarav Mehta",
            "email": "Aarav@Example.com",
            "password": "StrongPassword123",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["email"] == "aarav@example.com"
    assert body["role"] == "INVESTIGATOR"
    assert "password_hash" not in body
    assert "password" not in body

    user = db_session.scalar(select(User).where(User.email == "aarav@example.com"))
    assert user is not None
    assert user.password_hash != "StrongPassword123"
    assert user.password_hash.startswith("$argon2")


def test_registration_blocks_role_escalation_and_duplicate_email(client) -> None:
    # Attempting to pass role="ADMIN" in public registration must be rejected
    escalate = client.post(
        "/api/auth/register",
        json={
            "full_name": "Mallory",
            "email": "mallory@example.com",
            "password": "Password123",
            "role": "ADMIN",
        },
    )
    assert escalate.status_code == 422

    first = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice",
            "email": "alice@example.com",
            "password": "Password123",
        },
    )
    assert first.status_code == 201

    duplicate = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Clone",
            "email": "ALICE@example.com",
            "password": "Password123",
        },
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "EMAIL_ALREADY_EXISTS"


def test_successful_login_cookie_session_and_logout(client) -> None:
    client.post(
        "/api/auth/register",
        json={
            "full_name": "Riya Sen",
            "email": "riya@example.com",
            "password": "Password123",
        },
    )
    login = client.post(
        "/api/auth/login",
        json={"email": "riya@example.com", "password": "Password123"},
    )
    assert login.status_code == 200
    settings = get_settings()
    assert settings.auth_cookie_name in login.cookies

    # Cookie-backed persistent session works on /api/auth/me without Bearer header
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "riya@example.com"

    logout = client.post("/api/auth/logout")
    assert logout.status_code == 200

    after_logout = client.get("/api/auth/me")
    assert after_logout.status_code == 401


def test_invalid_credentials_return_generic_error(client) -> None:
    client.post(
        "/api/auth/register",
        json={
            "full_name": "Riya Sen",
            "email": "riya@example.com",
            "password": "Password123",
        },
    )
    wrong_pw = client.post(
        "/api/auth/login",
        json={"email": "riya@example.com", "password": "WrongPassword99"},
    )
    unknown_email = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "Password123"},
    )
    assert wrong_pw.status_code == 401
    assert unknown_email.status_code == 401
    assert wrong_pw.json()["error"]["message"] == unknown_email.json()["error"]["message"]
    assert wrong_pw.json()["error"]["message"] == "Invalid email or password."


def test_expired_invalid_and_missing_tokens(client) -> None:
    unauth = client.get("/api/investigations")
    assert unauth.status_code == 401

    invalid_token = client.get(
        "/api/auth/me",
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert invalid_token.status_code == 401
    assert invalid_token.json()["error"]["code"] == "INVALID_TOKEN"

    user, _ = _register_and_login(client, "Token User", "token@example.com", "Password123")
    expired_token, _ = create_access_token(
        subject=str(user["id"]),
        role=user["role"],
        expires_delta=timedelta(minutes=-5),
    )
    client.cookies.clear()
    expired_resp = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert expired_resp.status_code == 401
    assert expired_resp.json()["error"]["code"] == "TOKEN_EXPIRED"


def test_role_based_permissions_and_admin_actions(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_login = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    )
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]

    inv_user, inv_token = _register_and_login(
        client, "Inv One", "inv1@example.com", "Password123"
    )
    viewer_user, viewer_token = _register_and_login(
        client, "Viewer Candidate", "viewer@example.com", "Password123"
    )

    # Non-admins cannot list users or read audit logs
    assert (
        client.get("/api/users", headers={"Authorization": f"Bearer {inv_token}"}).status_code
        == 403
    )
    assert (
        client.get("/api/audit-logs", headers={"Authorization": f"Bearer {inv_token}"}).status_code
        == 403
    )

    # Admin updates second user to VIEWER
    demote = client.patch(
        f"/api/users/{viewer_user['id']}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert demote.status_code == 200
    assert demote.json()["role"] == "VIEWER"

    # VIEWER cannot create an investigation
    viewer_create = client.post(
        "/api/investigations",
        json={
            "case_title": "Unauthorized Viewer Case",
            "case_description": "Viewer attempting to create a case directly.",
            "case_reference": "CASE-VIEWER-01",
            "investigation_purpose": "Authorized security triage verification",
        },
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert viewer_create.status_code == 403

    # Admin can view audit logs
    logs = client.get(
        "/api/audit-logs",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert logs.status_code == 200
    actions = {item["action"] for item in logs.json()["items"]}
    assert "UPDATE_USER_ROLE" in actions


def test_case_lifecycle_case_level_access_and_audit_logs(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    inv_a, token_a = _register_and_login(client, "Inv A", "inva@example.com", "Password123")
    inv_b, token_b = _register_and_login(client, "Inv B", "invb@example.com", "Password123")
    viewer, viewer_token = _register_and_login(
        client, "Read Only", "readonly@example.com", "Password123"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )

    # Purpose validation rejects trivial placeholders
    bad_purpose = client.post(
        "/api/investigations",
        json={
            "case_title": "Phishing Review",
            "case_description": "Investigating lookalike domain indicators.",
            "case_reference": "CASE-BAD-PURPOSE",
            "investigation_purpose": "test",
        },
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert bad_purpose.status_code == 422

    # Investigator A creates investigation
    created = client.post(
        "/api/investigations",
        json={
            "case_title": "Lookalike Domain Triage",
            "case_description": "Reviewing suspicious domain registration metadata.",
            "case_reference": "CASE-2026-101",
            "investigation_purpose": "Authorized phishing defense triage for internal security team",
            "status": "ACTIVE",
        },
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert created.status_code == 201
    case_id = created.json()["id"]
    assert created.json()["created_by"] == inv_a["id"]

    # Investigator B cannot view, update, or archive A's unshared case
    assert (
        client.get(
            f"/api/investigations/{case_id}",
            headers={"Authorization": f"Bearer {token_b}"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"/api/investigations/{case_id}",
            json={"case_title": "Hijacked Title"},
            headers={"Authorization": f"Bearer {token_b}"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/investigations/{case_id}",
            headers={"Authorization": f"Bearer {token_b}"},
        ).status_code
        == 403
    )

    # Investigator A grants VIEWER access to viewer user and EDITOR access to Investigator B
    client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": viewer["id"], "permission": MemberPermission.VIEWER.value},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": inv_b["id"], "permission": MemberPermission.EDITOR.value},
        headers={"Authorization": f"Bearer {token_a}"},
    )

    # VIEWER can read permitted case but cannot edit or archive
    assert (
        client.get(
            f"/api/investigations/{case_id}",
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 200
    )
    assert (
        client.put(
            f"/api/investigations/{case_id}",
            json={"case_title": "Viewer Edit Attempt"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 403
    )

    # EDITOR (Investigator B) can update but cannot archive (owner/admin only)
    updated = client.put(
        f"/api/investigations/{case_id}",
        json={"status": "IN_REVIEW", "case_title": "Lookalike Domain Triage v2"},
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "IN_REVIEW"
    assert updated.json()["case_title"] == "Lookalike Domain Triage v2"

    assert (
        client.delete(
            f"/api/investigations/{case_id}",
            headers={"Authorization": f"Bearer {token_b}"},
        ).status_code
        == 403
    )

    # ADMIN can view any case; Investigator A (owner) can archive
    assert (
        client.get(
            f"/api/investigations/{case_id}",
            headers={"Authorization": f"Bearer {admin_token}"},
        ).status_code
        == 200
    )
    archived = client.delete(
        f"/api/investigations/{case_id}",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert archived.status_code == 200
    assert archived.json()["status"] == InvestigationStatus.ARCHIVED.value

    # Record still exists in DB (archived, not permanently deleted)
    db_case = db_session.get(Investigation, case_id)
    assert db_case is not None
    assert db_case.status == InvestigationStatus.ARCHIVED.value

    # Audit log entries created without leaking secrets
    audit_actions = list(
        db_session.scalars(
            select(AuditLog.action).where(AuditLog.resource_id == str(case_id))
        ).all()
    )
    assert "CREATE_INVESTIGATION" in audit_actions
    assert "UPDATE_INVESTIGATION" in audit_actions
    assert "ARCHIVE_INVESTIGATION" in audit_actions


def test_login_rate_limiting(client) -> None:
    settings = get_settings()
    for _ in range(settings.auth_rate_limit_max_attempts):
        resp = client.post(
            "/api/auth/login",
            json={"email": "ratelimit@example.com", "password": "Password123"},
        )
        assert resp.status_code == 401

    throttled = client.post(
        "/api/auth/login",
        json={"email": "ratelimit@example.com", "password": "Password123"},
    )
    assert throttled.status_code == 429
    assert throttled.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"


def test_member_assignment_removal_and_unauthorized_guards(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    owner, owner_token = _register_and_login(
        client, "Case Owner", "owner@example.com", "Password123"
    )
    collaborator, collab_token = _register_and_login(
        client, "Collaborator", "collab@example.com", "Password123"
    )
    outsider, outsider_token = _register_and_login(
        client, "Outsider", "outsider@example.com", "Password123"
    )
    viewer, viewer_token = _register_and_login(
        client, "Case Viewer", "caseviewer@example.com", "Password123"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )

    created = client.post(
        "/api/investigations",
        json={
            "case_title": "Member Access Control Case",
            "case_description": "Testing member listing, assignment, update, and removal.",
            "case_reference": "CASE-MEM-001",
            "investigation_purpose": "Authorized security investigation access control test",
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert created.status_code == 201
    case_id = created.json()["id"]

    # Available users list succeeds for owner and excludes owner
    available = client.get(
        f"/api/investigations/{case_id}/available-users",
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert available.status_code == 200
    available_ids = {u["id"] for u in available.json()}
    assert owner["id"] not in available_ids
    assert collaborator["id"] in available_ids
    assert viewer["id"] in available_ids

    # Unauthorized outsider & viewer cannot list available users or assign/remove members
    for bad_token in (outsider_token, viewer_token):
        assert (
            client.get(
                f"/api/investigations/{case_id}/available-users",
                headers={"Authorization": f"Bearer {bad_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/investigations/{case_id}/members",
                json={"user_id": outsider["id"], "permission": "VIEWER"},
                headers={"Authorization": f"Bearer {bad_token}"},
            ).status_code
            == 403
        )

    # Cannot assign EDITOR to a system VIEWER account
    viewer_editor_err = client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": viewer["id"], "permission": "EDITOR"},
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert viewer_editor_err.status_code == 400
    assert viewer_editor_err.json()["error"]["code"] == "VIEWER_PERMISSION_MISMATCH"

    # Owner assigns collaborator as EDITOR
    assigned = client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": collaborator["id"], "permission": "EDITOR"},
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert assigned.status_code == 200
    assert any(
        m["user_id"] == collaborator["id"] and m["permission"] == "EDITOR"
        for m in assigned.json()["members"]
    )

    # Collaborator (EDITOR) still cannot manage members or remove owner
    assert (
        client.get(
            f"/api/investigations/{case_id}/available-users",
            headers={"Authorization": f"Bearer {collab_token}"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/investigations/{case_id}/members/{owner['id']}",
            headers={"Authorization": f"Bearer {collab_token}"},
        ).status_code
        == 403
    )

    # Admin cannot remove or downgrade the case creator
    assert (
        client.delete(
            f"/api/investigations/{case_id}/members/{owner['id']}",
            headers={"Authorization": f"Bearer {admin_token}"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            f"/api/investigations/{case_id}/members",
            json={"user_id": owner["id"], "permission": "VIEWER"},
            headers={"Authorization": f"Bearer {admin_token}"},
        ).status_code
        == 400
    )

    # Owner removes collaborator; collaborator immediately loses access
    removed = client.delete(
        f"/api/investigations/{case_id}/members/{collaborator['id']}",
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert removed.status_code == 200
    assert all(m["user_id"] != collaborator["id"] for m in removed.json()["members"])
    assert (
        client.get(
            f"/api/investigations/{case_id}",
            headers={"Authorization": f"Bearer {collab_token}"},
        ).status_code
        == 403
    )

    # Audit log records assignment and removal
    actions = list(
        db_session.scalars(
            select(AuditLog.action).where(AuditLog.resource_id == str(case_id))
        ).all()
    )
    assert "ASSIGN_INVESTIGATION_MEMBER" in actions
    assert "REMOVE_INVESTIGATION_MEMBER" in actions


def test_security_headers_cookies_and_validation_redaction(client) -> None:
    from app.config import Settings

    # Production environment enforces Secure cookie flag
    assert Settings(app_env="production").cookie_secure is True
    assert Settings(app_env="development").cookie_secure is False

    # Weak password validation error must never echo the submitted password
    weak = client.post(
        "/api/auth/register",
        json={
            "full_name": "Sec Tester",
            "email": "sectest@example.com",
            "password": "pw123",
        },
    )
    assert weak.status_code == 422
    assert "pw123" not in weak.text
    for err in weak.json()["error"]["details"]["errors"]:
        assert "input" not in err

    # Cookie carries HttpOnly and SameSite=lax
    client.post(
        "/api/auth/register",
        json={
            "full_name": "Sec Tester",
            "email": "sectest@example.com",
            "password": "StrongPassword123",
        },
    )
    login = client.post(
        "/api/auth/login",
        json={"email": "sectest@example.com", "password": "StrongPassword123"},
    )
    assert login.status_code == 200
    set_cookie = login.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie

    # CORS allows configured frontend origin and rejects unknown origin
    allowed_cors = client.get(
        "/api/health",
        headers={"Origin": "http://127.0.0.1:5174"},
    )
    assert allowed_cors.headers.get("access-control-allow-origin") == "http://127.0.0.1:5174"

    disallowed_cors = client.get(
        "/api/health",
        headers={"Origin": "https://untrusted.example.com"},
    )
    assert disallowed_cors.headers.get("access-control-allow-origin") is None
