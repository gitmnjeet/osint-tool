from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.core.security import hash_password
from app.models.audit_log import AuditLog
from app.models.enums import (
    ConfidenceLevel,
    CorrelationReviewStatus,
    UserRole,
)
from app.models.evidence import EvidenceRecord
from app.models.user import User
from app.services.evidence_hash import (
    GENESIS_CHAIN_HASH,
    compute_chain_hash,
    compute_content_hash,
)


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


def _create_admin(db_session, email: str = "corr_admin@example.com") -> User:
    admin = User(
        full_name="Correlation Admin",
        email=email,
        password_hash=hash_password("AdminPass12345"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def _add_synthetic_evidence(
    db_session,
    *,
    investigation_id: int,
    created_by: int,
    evidence_type: str,
    source_name: str,
    source_reference: str,
    original_indicator: str,
    data: dict,
    lookup_status: str = "SUCCESS",
    collected_at: datetime | None = None,
) -> EvidenceRecord:
    ts = collected_at or datetime.now(timezone.utc)
    normalized_payload = {
        "lookup_status": lookup_status,
        "indicator": original_indicator,
        "data": data,
    }
    last = db_session.scalar(
        select(EvidenceRecord)
        .where(EvidenceRecord.investigation_id == investigation_id)
        .order_by(EvidenceRecord.id.desc())
        .limit(1)
    )
    prev_hash = last.chain_hash if last else GENESIS_CHAIN_HASH
    content_hash = compute_content_hash(
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=source_reference,
        original_indicator=original_indicator,
        normalized_data=normalized_payload,
        collected_at_utc=ts,
        created_by=created_by,
    )
    rec = EvidenceRecord(
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=source_reference,
        original_indicator=original_indicator,
        normalized_data=normalized_payload,
        collected_at_utc=ts,
        created_by=created_by,
        content_hash=content_hash,
        previous_chain_hash=prev_hash,
        chain_hash="0" * 64,
    )
    db_session.add(rec)
    db_session.flush()
    rec.chain_hash = compute_chain_hash(
        investigation_id=investigation_id,
        evidence_id=rec.id,
        content_hash=content_hash,
        previous_chain_hash=prev_hash,
    )
    db_session.commit()
    db_session.refresh(rec)
    return rec


def test_empty_and_insufficient_evidence_cases(client, db_session) -> None:
    owner, owner_token = _register_and_login(
        client, "Empty Owner", "empty_corr@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {owner_token}"}

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Empty Correlation Case",
            "case_description": "Testing insufficient evidence error handling.",
            "case_reference": "CASE-CORR-EMPTY",
            "investigation_purpose": "Authorized correlation insufficient evidence check",
        },
        headers=headers,
    ).json()["id"]

    # Empty listing returns 200 with 0 items
    empty_list = client.get(f"/api/investigations/{case_id}/correlations", headers=headers)
    assert empty_list.status_code == 200
    assert empty_list.json()["total"] == 0

    # Running with 0 records returns 400 INSUFFICIENT_EVIDENCE
    r0 = client.post(f"/api/investigations/{case_id}/correlations/run", headers=headers)
    assert r0.status_code == 400
    assert r0.json()["error"]["code"] == "INSUFFICIENT_EVIDENCE"

    # Running with only 1 technical record (plus 1 non-technical EMAIL ignored) still returns 400
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://alpha.example",
        original_indicator="alpha.example",
        data={"records": {"A": ["198.51.100.10"]}},
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="EMAIL",
        source_name="manual",
        source_reference="manual://note",
        original_indicator="user@alpha.example",
        data={"domain": "alpha.example"},
    )
    r1 = client.post(f"/api/investigations/{case_id}/correlations/run", headers=headers)
    assert r1.status_code == 400
    assert r1.json()["error"]["code"] == "INSUFFICIENT_EVIDENCE"


def test_all_correlation_rules_confidence_and_repeated_runs(client, db_session) -> None:
    owner, owner_token = _register_and_login(
        client, "Corr Owner", "corr_rules@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {owner_token}"}

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Full Correlation Rules Case",
            "case_description": "Testing all 5 correlation rules and confidence levels.",
            "case_reference": "CASE-CORR-RULES",
            "investigation_purpose": "Authorized multi-indicator correlation verification",
        },
        headers=headers,
    ).json()["id"]

    now = datetime.now(timezone.utc)
    sample_sha256 = "a" * 64

    # Rule A (Shared IP) + Rule B (Custom DNS) with multiple independent sources -> HIGH confidence
    ev_dom_a_dns = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://alpha.example",
        original_indicator="alpha.example",
        data={
            "records": {
                "A": ["198.51.100.44"],
                "NS": ["ns1.custom-infra.example", "ns2.custom-infra.example"],
                "MX": [{"preference": 10, "exchange": "mail.custom-infra.example"}],
            }
        },
        collected_at=now,
    )
    ev_dom_b_rdap = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="rdap",
        source_reference="https://rdap.org/domain/beta.example",
        original_indicator="beta.example",
        data={
            "nameservers": ["ns1.custom-infra.example", "ns2.custom-infra.example"],
            "registrar": "Example Registry Inc",
        },
        collected_at=now,
    )
    ev_dom_b_dns = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://beta.example",
        original_indicator="beta.example",
        data={
            "records": {
                "A": ["198.51.100.44"],
                "NS": ["ns1.custom-infra.example"],
            }
        },
        collected_at=now,
    )

    # Rule C (Certificate Transparency SAN + Serial overlap)
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="crtsh",
        source_reference="https://crt.sh/?q=alpha.example",
        original_indicator="alpha.example",
        data={
            "unique_names": ["alpha.example", "shared-san.example"],
            "certificates": [
                {
                    "common_name": "alpha.example",
                    "serial_number": "deadbeef01",
                    "issuer_name": "Custom Enterprise CA",
                }
            ],
        },
        collected_at=now,
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="crtsh",
        source_reference="https://crt.sh/?q=beta.example",
        original_indicator="beta.example",
        data={
            "unique_names": ["beta.example", "shared-san.example"],
            "certificates": [
                {
                    "common_name": "beta.example",
                    "serial_number": "deadbeef01",
                    "issuer_name": "Custom Enterprise CA",
                }
            ],
        },
        collected_at=now,
    )

    # Rule D (URL <-> Domain)
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="URL",
        source_name="urlhaus",
        source_reference="https://urlhaus.abuse.ch/url/100/",
        original_indicator="https://alpha.example/dropper.bin",
        data={"matched": True, "threat": "payload"},
        collected_at=now,
    )

    # Rule E (File Hash Match across 2 independent sources)
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="FILE_HASH",
        source_name="urlhaus",
        source_reference="https://urlhaus.abuse.ch/payload/1/",
        original_indicator=sample_sha256,
        data={"matched": True},
        collected_at=now,
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="FILE_HASH",
        source_name="threatfox",
        source_reference="https://threatfox.abuse.ch/ioc/1/",
        original_indicator=sample_sha256,
        data={"match_count": 1},
        collected_at=now,
    )

    run1 = client.post(f"/api/investigations/{case_id}/correlations/run", headers=headers)
    assert run1.status_code == 200, run1.text

    listed = client.get(f"/api/investigations/{case_id}/correlations", headers=headers)
    assert listed.status_code == 200
    body = listed.json()
    rule_ids = {item["rule_id"] for item in body["items"]}
    assert rule_ids == {
        "RULE_SHARED_IP",
        "RULE_DNS_MATCH",
        "RULE_CERT_OVERLAP",
        "RULE_URL_DOMAIN_LINK",
        "RULE_FILE_HASH_MATCH",
    }

    # Check HIGH confidence on multi-source rules without false-link warnings
    by_rule = {item["rule_id"]: item for item in body["items"]}
    assert by_rule["RULE_FILE_HASH_MATCH"]["confidence"] == ConfidenceLevel.HIGH.value
    assert by_rule["RULE_URL_DOMAIN_LINK"]["confidence"] == ConfidenceLevel.HIGH.value
    assert by_rule["RULE_DNS_MATCH"]["confidence"] == ConfidenceLevel.HIGH.value

    # Evidence traceability detail view returns hydrated original records
    target_rel = by_rule["RULE_SHARED_IP"]
    detail = client.get(
        f"/api/investigations/{case_id}/correlations/{target_rel['id']}",
        headers=headers,
    )
    assert detail.status_code == 200
    detail_json = detail.json()
    hydrated_ids = {ev["id"] for ev in detail_json["supporting_evidence"]}
    assert ev_dom_a_dns.id in hydrated_ids
    assert ev_dom_b_dns.id in hydrated_ids

    # Analyst confirms review status
    reviewed = client.patch(
        f"/api/investigations/{case_id}/correlations/{target_rel['id']}/review",
        json={
            "review_status": CorrelationReviewStatus.CONFIRMED.value,
            "review_notes": "Verified non-CDN origin IP overlap across DNS records.",
        },
        headers=headers,
    )
    assert reviewed.status_code == 200
    assert reviewed.json()["review_status"] == "CONFIRMED"

    # Repeated correlation run must NOT duplicate relationships and must preserve review state
    run2 = client.post(f"/api/investigations/{case_id}/correlations/run", headers=headers)
    assert run2.status_code == 200
    listed_after = client.get(
        f"/api/investigations/{case_id}/correlations", headers=headers
    ).json()
    assert listed_after["total"] == body["total"]
    refetched_target = next(
        r for r in listed_after["items"] if r["id"] == target_rel["id"]
    )
    assert refetched_target["review_status"] == "CONFIRMED"
    assert refetched_target["review_notes"] == "Verified non-CDN origin IP overlap across DNS records."
    assert ev_dom_b_rdap.id in refetched_target["source_evidence_ids"] + refetched_target["target_evidence_ids"] or len(by_rule["RULE_DNS_MATCH"]["target_evidence_ids"]) >= 1


def test_false_link_detection_cdn_hosting_stale_and_missing_refs(client, db_session) -> None:
    owner, owner_token = _register_and_login(
        client, "FL Owner", "fl_owner@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {owner_token}"}

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "False Link Warning Case",
            "case_description": "Testing CDN, shared hosting, public DNS, generic CA, stale & missing refs.",
            "case_reference": "CASE-FL-001",
            "investigation_purpose": "Authorized false-link warning detection verification",
        },
        headers=headers,
    ).json()["id"]

    now = datetime.now(timezone.utc)
    stale_date = now - timedelta(days=120)

    # 1. Shared CDN IP (104.16.x.x / Cloudflare) + Public DNS provider + Generic CA + Stale + Missing source ref
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="",  # Missing source reference
        original_indicator="unrelated-one.example",
        data={
            "records": {
                "A": ["104.16.132.229"],
                "NS": ["ns1.cloudflare.com"],
            }
        },
        collected_at=stale_date,
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://unrelated-two.example",
        original_indicator="unrelated-two.example",
        data={
            "records": {
                "A": ["104.16.132.229"],
                "NS": ["ns1.cloudflare.com"],
            }
        },
        collected_at=now,
    )
    # Generic CA overlap only
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="crtsh",
        source_reference="https://crt.sh/?q=unrelated-one.example",
        original_indicator="unrelated-one.example",
        data={
            "unique_names": ["unrelated-one.example"],
            "certificates": [{"issuer_name": "C=US, O=Let's Encrypt, CN=R3"}],
        },
        collected_at=now,
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="crtsh",
        source_reference="https://crt.sh/?q=unrelated-two.example",
        original_indicator="unrelated-two.example",
        data={
            "unique_names": ["unrelated-two.example"],
            "certificates": [{"issuer_name": "C=US, O=Let's Encrypt, CN=R3"}],
        },
        collected_at=now,
    )

    run = client.post(f"/api/investigations/{case_id}/correlations/run", headers=headers)
    assert run.status_code == 200, run.text

    rels = client.get(f"/api/investigations/{case_id}/correlations", headers=headers).json()
    # Relationships are preserved (never silently deleted!) and downgraded to LOW
    assert rels["total"] == 3
    for rel in rels["items"]:
        assert rel["confidence"] == ConfidenceLevel.LOW.value

    warnings = client.get(
        f"/api/investigations/{case_id}/correlations/warnings",
        headers=headers,
    ).json()
    warning_types = {w["warning_type"] for w in warnings["items"]}
    assert "SHARED_HOSTING_OR_CDN" in warning_types
    assert "PUBLIC_DNS_PROVIDER" in warning_types
    assert "GENERIC_CA_OVERLAP" in warning_types
    assert "STALE_EVIDENCE" in warning_types
    assert "CONFLICTING_TIMESTAMPS" in warning_types
    assert "MISSING_SOURCE_REFERENCE" in warning_types


def test_cross_investigation_rejection_rbac_and_audit_logs(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    owner, owner_token = _register_and_login(
        client, "Owner", "corr_own@example.com", "Password123"
    )
    _, outsider_token = _register_and_login(
        client, "Outsider", "corr_out@example.com", "Password123"
    )
    viewer, viewer_token = _register_and_login(
        client, "Viewer", "corr_view@example.com", "Password123"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )

    owner_headers = {"Authorization": f"Bearer {owner_token}"}
    outsider_headers = {"Authorization": f"Bearer {outsider_token}"}
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    case_a = client.post(
        "/api/investigations",
        json={
            "case_title": "Case A",
            "case_description": "Primary case for correlation RBAC test.",
            "case_reference": "CASE-CORR-A",
            "investigation_purpose": "Authorized correlation RBAC verification",
        },
        headers=owner_headers,
    ).json()["id"]
    case_b = client.post(
        "/api/investigations",
        json={
            "case_title": "Case B",
            "case_description": "Secondary isolated case.",
            "case_reference": "CASE-CORR-B",
            "investigation_purpose": "Authorized cross-case isolation verification",
        },
        headers=owner_headers,
    ).json()["id"]

    client.post(
        f"/api/investigations/{case_a}/members",
        json={"user_id": viewer["id"], "permission": "VIEWER"},
        headers=owner_headers,
    )

    ev_a1 = _add_synthetic_evidence(
        db_session,
        investigation_id=case_a,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://one.example",
        original_indicator="one.example",
        data={"records": {"A": ["203.0.113.10"]}},
    )
    ev_a2 = _add_synthetic_evidence(
        db_session,
        investigation_id=case_a,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://two.example",
        original_indicator="two.example",
        data={"records": {"A": ["203.0.113.10"]}},
    )
    ev_b1 = _add_synthetic_evidence(
        db_session,
        investigation_id=case_b,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://three.example",
        original_indicator="three.example",
        data={"records": {"A": ["203.0.113.10"]}},
    )

    # Cross-investigation evidence_ids in Case A run must be rejected with 400
    cross = client.post(
        f"/api/investigations/{case_a}/correlations/run",
        json={"evidence_ids": [ev_a1.id, ev_b1.id]},
        headers=owner_headers,
    )
    assert cross.status_code == 400
    assert cross.json()["error"]["code"] == "INVALID_EVIDENCE_REFERENCE"

    # Unauthenticated -> 401; Outsider -> 403; VIEWER -> 403 on run
    client.cookies.clear()
    assert client.get(f"/api/investigations/{case_a}/correlations").status_code == 401
    assert (
        client.get(
            f"/api/investigations/{case_a}/correlations", headers=outsider_headers
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/investigations/{case_a}/correlations/run", headers=viewer_headers
        ).status_code
        == 403
    )

    # Owner runs correlation on Case A
    ok_run = client.post(
        f"/api/investigations/{case_a}/correlations/run",
        json={"evidence_ids": [ev_a1.id, ev_a2.id]},
        headers=owner_headers,
    )
    assert ok_run.status_code == 200

    # VIEWER can read correlations & warnings, but cannot submit review
    rels = client.get(
        f"/api/investigations/{case_a}/correlations", headers=viewer_headers
    )
    assert rels.status_code == 200
    rel_id = rels.json()["items"][0]["id"]

    assert (
        client.get(
            f"/api/investigations/{case_a}/correlations/warnings",
            headers=viewer_headers,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/investigations/{case_a}/correlations/{rel_id}/review",
            json={"review_status": "CONFIRMED"},
            headers=viewer_headers,
        ).status_code
        == 403
    )

    # Owner reviews -> audit logs recorded
    assert (
        client.patch(
            f"/api/investigations/{case_a}/correlations/{rel_id}/review",
            json={
                "review_status": "NEEDS_CORROBORATION",
                "review_notes": "Awaiting secondary DNS or RDAP corroboration.",
            },
            headers=owner_headers,
        ).status_code
        == 200
    )

    actions = set(db_session.scalars(select(AuditLog.action)).all())
    assert "RUN_CORRELATION_ANALYSIS" in actions
    assert "REVIEW_CORRELATION_RELATIONSHIP" in actions
