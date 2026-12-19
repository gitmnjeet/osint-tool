from sqlalchemy import select

from app.config import get_settings
from app.core.security import hash_password
from app.models.audit_log import AuditLog
from app.models.enums import UserRole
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


def _create_admin(db_session, email: str = "id_admin@example.com") -> User:
    admin = User(
        full_name="Identifier Admin",
        email=email,
        password_hash=hash_password("AdminPass12345"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def test_identifiers_require_authentication(client) -> None:
    assert client.get("/api/identifiers/supported-types").status_code == 401
    assert client.post("/api/identifiers/detect", json={"value": "8.8.8.8"}).status_code == 401
    assert (
        client.post("/api/identifiers/validate", json={"value": "8.8.8.8"}).status_code == 401
    )


def test_supported_types_and_auto_detection(client) -> None:
    _, token = _register_and_login(client, "Analyst", "analyst@example.com", "Password123")
    headers = {"Authorization": f"Bearer {token}"}

    types_resp = client.get("/api/identifiers/supported-types", headers=headers)
    assert types_resp.status_code == 200
    type_names = {item["type"] for item in types_resp.json()["items"]}
    assert type_names == {
        "EMAIL",
        "DOMAIN",
        "IP_ADDRESS",
        "URL",
        "USERNAME",
        "PHONE_NUMBER",
        "FILE_HASH",
    }

    samples = [
        ("analyst@Example.COM", "EMAIL", False),
        ("Sub.Example-Domain.ORG", "DOMAIN", False),
        ("8.8.8.8", "IP_ADDRESS", False),
        ("2001:4860:4860::8888", "IP_ADDRESS", False),
        ("https://example.com/path", "URL", False),
        ("analyst_handle", "USERNAME", False),
        ("+1 415 555 0199", "PHONE_NUMBER", False),
        ("d41d8cd98f00b204e9800998ecf8427e", "FILE_HASH", False),
    ]
    for value, expected_type, expected_ambiguous in samples:
        resp = client.post("/api/identifiers/detect", json={"value": value}, headers=headers)
        assert resp.status_code == 200, value
        body = resp.json()
        assert body["detected_type"] == expected_type
        assert body["is_ambiguous"] is expected_ambiguous

    # Ambiguous inputs must request manual selection instead of guessing
    for ambiguous_value in ("9876543210", "example.com/login", "@handle_only"):
        amb = client.post(
            "/api/identifiers/detect",
            json={"value": ambiguous_value},
            headers=headers,
        )
        assert amb.status_code == 200
        data = amb.json()
        assert data["is_ambiguous"] is True
        assert data["detected_type"] is None
        assert data["validation_status"] == "NEEDS_REVIEW"
        assert len(data["candidate_types"]) >= 1


def test_email_domain_and_username_validation_and_normalization(client) -> None:
    _, token = _register_and_login(client, "Analyst", "norm@example.com", "Password123")
    headers = {"Authorization": f"Bearer {token}"}

    # Email normalizes domain casing
    email_ok = client.post(
        "/api/identifiers/validate",
        json={"value": "  Investigator@EXAMPLE.ORG  ", "identifier_type": "EMAIL"},
        headers=headers,
    )
    assert email_ok.status_code == 200
    assert email_ok.json()["validation_status"] == "VALID"
    assert email_ok.json()["normalized_value"] == "Investigator@example.org"
    assert email_ok.json()["metadata"]["identity_verified"] is False

    email_bad = client.post(
        "/api/identifiers/validate",
        json={"value": "invalid-email@", "identifier_type": "EMAIL"},
        headers=headers,
    )
    assert email_bad.status_code == 200
    assert email_bad.json()["validation_status"] == "INVALID"

    # Domain normalizes case and trailing dot
    dom_ok = client.post(
        "/api/identifiers/validate",
        json={"value": "Sub.Example-Site.COM.", "identifier_type": "DOMAIN"},
        headers=headers,
    )
    assert dom_ok.status_code == 200
    assert dom_ok.json()["validation_status"] == "VALID"
    assert dom_ok.json()["normalized_value"] == "sub.example-site.com"

    dom_bad = client.post(
        "/api/identifiers/validate",
        json={"value": "not_a_domain!.com", "identifier_type": "DOMAIN"},
        headers=headers,
    )
    assert dom_bad.status_code == 200
    assert dom_bad.json()["validation_status"] == "INVALID"

    # Username preserves exact casing
    user_ok = client.post(
        "/api/identifiers/validate",
        json={"value": "  CyberAnalyst_01 ", "identifier_type": "USERNAME"},
        headers=headers,
    )
    assert user_ok.status_code == 200
    assert user_ok.json()["validation_status"] == "VALID"
    assert user_ok.json()["normalized_value"] == "CyberAnalyst_01"

    user_bad = client.post(
        "/api/identifiers/validate",
        json={"value": "bad user <script>", "identifier_type": "USERNAME"},
        headers=headers,
    )
    assert user_bad.status_code == 200
    assert user_bad.json()["validation_status"] == "INVALID"


def test_ipv4_and_ipv6_classification(client) -> None:
    _, token = _register_and_login(client, "Net", "net@example.com", "Password123")
    headers = {"Authorization": f"Bearer {token}"}

    cases = [
        ("8.8.8.8", "VALID", "public_routable", True, 4),
        ("192.168.1.25", "VALID", "private", False, 4),
        ("127.0.0.1", "VALID", "loopback", False, 4),
        ("240.0.0.1", "VALID", "reserved", False, 4),
        ("2001:4860:4860:0000:0000:0000:0000:8888", "VALID", "public_routable", True, 6),
        ("::1", "VALID", "loopback", False, 6),
        ("fc00::1", "VALID", "private", False, 6),
        ("999.999.1.1", "INVALID", "malformed_ip", None, None),
    ]
    for raw_ip, status, classification, eligible, version in cases:
        resp = client.post(
            "/api/identifiers/validate",
            json={"value": raw_ip, "identifier_type": "IP_ADDRESS"},
            headers=headers,
        )
        assert resp.status_code == 200, raw_ip
        body = resp.json()
        assert body["validation_status"] == status
        assert body["classification"] == classification
        if version is not None:
            assert body["metadata"]["ip_version"] == version
            assert body["metadata"]["enrichment_eligible"] is eligible

    # IPv6 canonical compression check
    v6 = client.post(
        "/api/identifiers/validate",
        json={"value": "2001:4860:4860:0000:0000:0000:0000:8888"},
        headers=headers,
    )
    assert v6.json()["normalized_value"] == "2001:4860:4860::8888"


def test_url_file_hash_and_phone_validation(client) -> None:
    _, token = _register_and_login(client, "Parser", "parser@example.com", "Password123")
    headers = {"Authorization": f"Bearer {token}"}

    # URL validation without fetching
    url_ok = client.post(
        "/api/identifiers/validate",
        json={"value": "HTTPS://Example.COM:443/report?id=42#frag", "identifier_type": "URL"},
        headers=headers,
    )
    assert url_ok.status_code == 200
    assert url_ok.json()["validation_status"] == "VALID"
    assert url_ok.json()["normalized_value"] == "https://example.com/report?id=42"
    assert url_ok.json()["metadata"]["scheme"] == "https"
    assert url_ok.json()["metadata"]["hostname"] == "example.com"

    url_xss = client.post(
        "/api/identifiers/validate",
        json={"value": "javascript:alert(1)", "identifier_type": "URL"},
        headers=headers,
    )
    assert url_xss.status_code == 200
    assert url_xss.json()["validation_status"] == "INVALID"

    url_local = client.post(
        "/api/identifiers/validate",
        json={"value": "http://127.0.0.1:8080/admin", "identifier_type": "URL"},
        headers=headers,
    )
    assert url_local.status_code == 200
    assert url_local.json()["validation_status"] == "NEEDS_REVIEW"
    assert url_local.json()["metadata"]["enrichment_eligible"] is False

    # File hash MD5, SHA-1, SHA-256
    hashes = [
        ("D41D8CD98F00B204E9800998ECF8427E", "VALID", "MD5"),
        ("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", "VALID", "SHA-1"),
        (
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "VALID",
            "SHA-256",
        ),
        ("abcdef12345", "INVALID", None),
    ]
    for h_val, status, algo in hashes:
        h_resp = client.post(
            "/api/identifiers/validate",
            json={"value": h_val, "identifier_type": "FILE_HASH"},
            headers=headers,
        )
        assert h_resp.status_code == 200
        assert h_resp.json()["validation_status"] == status
        if algo:
            assert h_resp.json()["normalized_value"] == h_val.lower()
            assert h_resp.json()["metadata"]["algorithm"] == algo

    # Phone number E.164 normalization & missing country code review
    phone_ok = client.post(
        "/api/identifiers/validate",
        json={"value": "+1 (650) 253-0000", "identifier_type": "PHONE_NUMBER"},
        headers=headers,
    )
    assert phone_ok.status_code == 200
    assert phone_ok.json()["validation_status"] == "VALID"
    assert phone_ok.json()["normalized_value"] == "+16502530000"
    assert phone_ok.json()["metadata"]["region_code"] == "US"
    assert phone_ok.json()["metadata"]["identity_verified"] is False

    phone_region = client.post(
        "/api/identifiers/validate",
        json={
            "value": "09876543210",
            "identifier_type": "PHONE_NUMBER",
            "default_region": "IN",
        },
        headers=headers,
    )
    assert phone_region.status_code == 200
    assert phone_region.json()["validation_status"] == "VALID"
    assert phone_region.json()["normalized_value"] == "+919876543210"

    phone_missing_cc = client.post(
        "/api/identifiers/validate",
        json={"value": "6502530000", "identifier_type": "PHONE_NUMBER"},
        headers=headers,
    )
    assert phone_missing_cc.status_code == 200
    assert phone_missing_cc.json()["validation_status"] == "NEEDS_REVIEW"


def test_investigation_identifier_integration_duplicates_authz_and_audit(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    _, owner_token = _register_and_login(client, "Owner", "idowner@example.com", "Password123")
    _, outsider_token = _register_and_login(
        client, "Outsider", "idoutsider@example.com", "Password123"
    )
    viewer, viewer_token = _register_and_login(
        client, "Viewer", "idviewer@example.com", "Password123"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )

    case_resp = client.post(
        "/api/investigations",
        json={
            "case_title": "Identifier Case Integration",
            "case_description": "Testing case-bound identifier validation and deduplication.",
            "case_reference": "CASE-ID-001",
            "investigation_purpose": "Authorized infrastructure correlation validation test",
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert case_resp.status_code == 201
    case_id = case_resp.json()["id"]

    # Grant VIEWER access to viewer user
    client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": viewer["id"], "permission": "VIEWER"},
        headers={"Authorization": f"Bearer {owner_token}"},
    )

    # Owner saves normalized domain
    saved = client.post(
        "/api/identifiers/validate",
        json={
            "value": "Example-Domain.COM",
            "investigation_id": case_id,
            "save_to_investigation": True,
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert saved.status_code == 200
    saved_id = saved.json()["saved_record_id"]
    assert saved_id is not None

    # Duplicate normalized value with different casing is blocked
    dup = client.post(
        "/api/identifiers/validate",
        json={
            "value": "example-domain.com.",
            "investigation_id": case_id,
            "save_to_investigation": True,
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "DUPLICATE_IDENTIFIER"

    # Outsider cannot view or save identifiers on restricted case
    assert (
        client.get(
            f"/api/investigations/{case_id}/identifiers",
            headers={"Authorization": f"Bearer {outsider_token}"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/identifiers/validate",
            json={
                "value": "8.8.8.8",
                "investigation_id": case_id,
                "save_to_investigation": True,
            },
            headers={"Authorization": f"Bearer {outsider_token}"},
        ).status_code
        == 403
    )

    # VIEWER can list permitted case identifiers but cannot save or delete them
    listed = client.get(
        f"/api/investigations/{case_id}/identifiers",
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["normalized_value"] == "example-domain.com"

    assert (
        client.post(
            "/api/identifiers/validate",
            json={
                "value": "8.8.8.8",
                "investigation_id": case_id,
                "save_to_investigation": True,
            },
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/investigations/{case_id}/identifiers/{saved_id}",
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 403
    )

    # Owner removes identifier
    deleted = client.delete(
        f"/api/investigations/{case_id}/identifiers/{saved_id}",
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert deleted.status_code == 204

    # Audit logs recorded identifier events
    actions = set(db_session.scalars(select(AuditLog.action)).all())
    assert "ADD_INVESTIGATION_IDENTIFIER" in actions
    assert "REMOVE_INVESTIGATION_IDENTIFIER" in actions


def test_identifier_input_size_and_rate_limit(client) -> None:
    _, token = _register_and_login(client, "Limit", "limit@example.com", "Password123")
    headers = {"Authorization": f"Bearer {token}"}

    # Oversized input rejected (> 2048 chars)
    too_long = "a" * 2050
    assert (
        client.post(
            "/api/identifiers/validate",
            json={"value": too_long, "identifier_type": "USERNAME"},
            headers=headers,
        ).status_code
        == 422
    )

    # Request frequency rate limit check
    settings = get_settings()
    for _ in range(settings.identifier_rate_limit_max_attempts):
        resp = client.post(
            "/api/identifiers/detect",
            json={"value": "8.8.8.8"},
            headers=headers,
        )
        assert resp.status_code == 200

    throttled = client.post(
        "/api/identifiers/detect",
        json={"value": "8.8.8.8"},
        headers=headers,
    )
    assert throttled.status_code == 429
    assert throttled.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
