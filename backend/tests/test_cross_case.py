from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.core.security import hash_password
from app.models.audit_log import AuditLog
from app.models.enums import (
    ConflictStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
    IdentifierType,
    OsintLookupStatus,
    UserRole,
)
from app.models.evidence import EvidenceRecord
from app.models.investigation_identifier import InvestigationIdentifier
from app.models.user import User
from app.services.evidence_hash import GENESIS_CHAIN_HASH, compute_chain_hash, compute_content_hash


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


def _create_admin(db_session, email: str = "cc_admin@example.com") -> User:
    admin = User(
        full_name="CrossCase Admin",
        email=email,
        password_hash=hash_password("AdminPass12345"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def _add_evidence(
    db_session,
    *,
    investigation_id: int,
    created_by: int,
    evidence_type: str,
    source_name: str,
    indicator: str,
    data: dict,
    collected_at_utc: datetime | None = None,
    record_category: str = "OBSERVATION",
    lookup_status: str = "SUCCESS",
) -> EvidenceRecord:
    ts = collected_at_utc or datetime.now(timezone.utc)
    payload = {
        "lookup_status": lookup_status,
        "indicator": indicator,
        "data": data,
    }
    last = db_session.scalar(
        select(EvidenceRecord)
        .where(EvidenceRecord.investigation_id == investigation_id)
        .order_by(EvidenceRecord.id.desc())
        .limit(1)
    )
    prev_hash = last.chain_hash if last else GENESIS_CHAIN_HASH
    ch = compute_content_hash(
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=f"{source_name}://{indicator}",
        original_indicator=indicator,
        normalized_data=payload,
        collected_at_utc=ts,
        created_by=created_by,
    )
    rec = EvidenceRecord(
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=f"{source_name}://{indicator}",
        original_indicator=indicator,
        normalized_data=payload,
        collected_at_utc=ts,
        created_by=created_by,
        content_hash=ch,
        previous_chain_hash=prev_hash,
        chain_hash=GENESIS_CHAIN_HASH,
        record_category=record_category,
        lookup_status=lookup_status,
    )
    db_session.add(rec)
    db_session.flush()
    rec.chain_hash = compute_chain_hash(
        investigation_id=investigation_id,
        evidence_id=rec.id,
        content_hash=ch,
        previous_chain_hash=prev_hash,
    )
    db_session.commit()
    db_session.refresh(rec)
    return rec


def test_cross_case_detection_normalization_duplicates_and_live_updates(client, db_session) -> None:
    user, token = _register_and_login(
        client, "CC Owner", "cc_detect@example.com", "Password1234"
    )
    headers = {"Authorization": f"Bearer {token}"}

    c1 = client.post(
        "/api/investigations",
        json={
            "case_title": "Case Alpha",
            "case_description": "First investigation.",
            "case_reference": "CC-DET-01",
            "investigation_purpose": "Authorized cross-case detection QA",
        },
        headers=headers,
    ).json()["id"]
    c2 = client.post(
        "/api/investigations",
        json={
            "case_title": "Case Beta",
            "case_description": "Second investigation.",
            "case_reference": "CC-DET-02",
            "investigation_purpose": "Authorized cross-case detection QA",
        },
        headers=headers,
    ).json()["id"]

    sha = "a" * 64
    # Different raw formats of domain, IPv6, file hash across cases
    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        indicator="Evil-Infra.EXAMPLE.",
        data={"records": {"A": ["198.51.100.77"]}},
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="rdap",
        indicator="evil-infra.example",
        data={"ldh_name": "evil-infra.example"},
    )
    # Duplicate inside c1 must NOT create duplicate relationships
    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="crtsh",
        indicator="evil-infra.example",
        data={"certificate_count": 1},
    )

    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="IP_ADDRESS",
        source_name="shodan_internetdb",
        indicator="2001:0db8:0000:0000:0000:0000:0000:0001",
        data={"ip": "2001:db8::1", "ports": [443]},
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="IP_ADDRESS",
        source_name="rdap",
        indicator="2001:db8::1",
        data={"handle": "NET6"},
    )
    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="FILE_HASH",
        source_name="virustotal",
        indicator=sha.upper(),
        data={"reputation": -5},
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="FILE_HASH",
        source_name="urlhaus",
        indicator=sha,
        data={"matched": True},
    )

    # Unsupported PHONE_NUMBER & FAILED_LOOKUP records must never appear as cross-case matches
    db_session.add_all(
        [
            InvestigationIdentifier(
                investigation_id=c1,
                identifier_type="PHONE_NUMBER",
                original_value="+14155550101",
                normalized_value="+14155550101",
                validation_status="VALID",
                validation_message="ok",
                classification="PUBLIC",
                added_by=user["id"],
            ),
            InvestigationIdentifier(
                investigation_id=c2,
                identifier_type="PHONE_NUMBER",
                original_value="+14155550101",
                normalized_value="+14155550101",
                validation_status="VALID",
                validation_message="ok",
                classification="PUBLIC",
                added_by=user["id"],
            ),
        ]
    )
    db_session.commit()

    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="threatfox",
        indicator="failed-only.example",
        data={},
        record_category="FAILED_LOOKUP",
        lookup_status=OsintLookupStatus.TIMEOUT.value,
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="threatfox",
        indicator="failed-only.example",
        data={},
        record_category="FAILED_LOOKUP",
        lookup_status=OsintLookupStatus.ERROR.value,
    )

    resp = client.get("/api/cross-case/indicators", headers=headers)
    assert resp.status_code == 200, resp.text
    items = resp.json()["items"]
    keys = {(item["indicator_type"], item["normalized_value"]) for item in items}
    assert ("DOMAIN", "evil-infra.example") in keys
    assert ("IP_ADDRESS", "2001:db8::1") in keys
    assert ("FILE_HASH", sha) in keys
    assert all(item["indicator_type"] != "PHONE_NUMBER" for item in items)
    assert ("DOMAIN", "failed-only.example") not in keys

    # Adding new evidence in Case 3 immediately updates investigation_count -> 3
    c3 = client.post(
        "/api/investigations",
        json={
            "case_title": "Case Gamma",
            "case_description": "Third investigation.",
            "case_reference": "CC-DET-03",
            "investigation_purpose": "Live update test",
        },
        headers=headers,
    ).json()["id"]
    _add_evidence(
        db_session,
        investigation_id=c3,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        indicator="evil-infra.example",
        data={"records": {"A": ["198.51.100.77"]}},
    )

    detail = client.get(
        "/api/cross-case/indicator-detail",
        params={"indicator_type": "DOMAIN", "normalized_value": "evil-infra.example"},
        headers=headers,
    )
    assert detail.status_code == 200
    assert detail.json()["investigation_count"] == 3
    # No duplicate edges per investigation in graph
    graph = client.get("/api/cross-case/graph", headers=headers).json()
    edge_ids = [e["id"] for e in graph["edges"]]
    assert len(edge_ids) == len(set(edge_ids))


def test_cross_case_confidence_duplicate_provider_stale_conflicts_and_cdn(
    client, db_session
) -> None:
    user, token = _register_and_login(
        client, "Conf Owner", "cc_conf@example.com", "Password1234"
    )
    headers = {"Authorization": f"Bearer {token}"}

    c1 = client.post(
        "/api/investigations",
        json={
            "case_title": "Conf Case 1",
            "case_description": "Confidence evaluation 1.",
            "case_reference": "CC-CONF-01",
            "investigation_purpose": "Authorized confidence QA",
        },
        headers=headers,
    ).json()["id"]
    c2 = client.post(
        "/api/investigations",
        json={
            "case_title": "Conf Case 2",
            "case_description": "Confidence evaluation 2.",
            "case_reference": "CC-CONF-02",
            "investigation_purpose": "Authorized confidence QA",
        },
        headers=headers,
    ).json()["id"]

    # 1. Duplicate underlying provider aliases (virustotal + virustotal_v3) -> single provider, UNVERIFIED_LEAD
    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="virustotal",
        indicator="dup-provider.example",
        data={"reputation": 0},
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="virustotal_v3",
        indicator="dup-provider.example",
        data={"reputation": 0},
    )

    # 2. Multiple independent fresh providers (dns + rdap) -> MATCHING_INDICATOR
    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        indicator="strong-multi.example",
        data={"records": {"A": ["198.51.100.50"]}},
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="rdap",
        indicator="strong-multi.example",
        data={"ldh_name": "strong-multi.example"},
    )

    # 3. Stale evidence (> 100 days) -> STALE warning & UNVERIFIED_LEAD
    old_ts = datetime.now(timezone.utc) - timedelta(days=120)
    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        indicator="stale-obs.example",
        data={"records": {"A": ["198.51.100.51"]}},
        collected_at_utc=old_ts,
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="rdap",
        indicator="stale-obs.example",
        data={"ldh_name": "stale-obs.example"},
    )

    # 4. Conflicting technical values (different DNS A IPs) -> CONFLICT_DETECTED & UNVERIFIED_LEAD
    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        indicator="conflict-obs.example",
        data={"records": {"A": ["198.51.100.61"]}},
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="DOMAIN",
        source_name="dns_lookup",
        indicator="conflict-obs.example",
        data={"records": {"A": ["198.51.100.62"]}},
    )

    # 5. Shared CDN IP (104.16.10.10) -> SHARED_HOSTING_OR_CDN warning & UNVERIFIED_LEAD
    _add_evidence(
        db_session,
        investigation_id=c1,
        created_by=user["id"],
        evidence_type="IP_ADDRESS",
        source_name="shodan_internetdb",
        indicator="104.16.10.10",
        data={"ip": "104.16.10.10", "hostnames": ["edge.cloudflare.example"]},
    )
    _add_evidence(
        db_session,
        investigation_id=c2,
        created_by=user["id"],
        evidence_type="IP_ADDRESS",
        source_name="rdap",
        indicator="104.16.10.10",
        data={"handle": "CLOUDFLARENET"},
    )

    d_dup = client.get(
        "/api/cross-case/indicator-detail",
        params={"indicator_type": "DOMAIN", "normalized_value": "dup-provider.example"},
        headers=headers,
    ).json()
    assert d_dup["independent_provider_count"] == 1
    assert d_dup["confidence_label"] == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value

    d_strong = client.get(
        "/api/cross-case/indicator-detail",
        params={"indicator_type": "DOMAIN", "normalized_value": "strong-multi.example"},
        headers=headers,
    ).json()
    assert d_strong["independent_provider_count"] == 2
    assert d_strong["confidence_label"] == EvidenceConfidenceLabel.MATCHING_INDICATOR.value

    d_stale = client.get(
        "/api/cross-case/indicator-detail",
        params={"indicator_type": "DOMAIN", "normalized_value": "stale-obs.example"},
        headers=headers,
    ).json()
    assert d_stale["freshness_status"] == FreshnessStatus.STALE.value
    assert d_stale["confidence_label"] == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    assert any(w["warning_type"] == "STALE_EVIDENCE" for w in d_stale["warnings"])

    d_conf = client.get(
        "/api/cross-case/indicator-detail",
        params={"indicator_type": "DOMAIN", "normalized_value": "conflict-obs.example"},
        headers=headers,
    ).json()
    assert d_conf["conflict_status"] == ConflictStatus.CONFLICT_DETECTED.value
    assert d_conf["confidence_label"] == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value

    d_cdn = client.get(
        "/api/cross-case/indicator-detail",
        params={"indicator_type": "IP_ADDRESS", "normalized_value": "104.16.10.10"},
        headers=headers,
    ).json()
    assert d_cdn["confidence_label"] == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    assert any(w["warning_type"] == "SHARED_HOSTING_OR_CDN" for w in d_cdn["warnings"])


def test_cross_case_rbac_admin_investigator_viewer_and_no_leakage(
    client, db_session
) -> None:
    # Unauthenticated calls must return 401
    assert client.get("/api/cross-case/summary").status_code == 401
    assert client.get("/api/cross-case/indicators").status_code == 401
    assert client.get("/api/cross-case/graph").status_code == 401
    assert client.get("/api/cross-case/export").status_code == 401

    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    inv1, inv1_token = _register_and_login(
        client, "Inv One", "cc_inv1@example.com", "Password1234"
    )
    inv2, inv2_token = _register_and_login(
        client, "Inv Two", "cc_inv2@example.com", "Password1234"
    )
    viewer, viewer_token = _register_and_login(
        client, "CC Viewer", "cc_viewer@example.com", "Password1234"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers=admin_headers,
    )
    client.cookies.clear()

    inv1_headers = {"Authorization": f"Bearer {inv1_token}"}
    inv2_headers = {"Authorization": f"Bearer {inv2_token}"}
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    case_a = client.post(
        "/api/investigations",
        json={
            "case_title": "Accessible Case A",
            "case_description": "Accessible to Inv1 & Viewer.",
            "case_reference": "CC-ACL-A",
            "investigation_purpose": "RBAC isolation verification",
        },
        headers=inv1_headers,
    ).json()["id"]
    case_b = client.post(
        "/api/investigations",
        json={
            "case_title": "Accessible Case B",
            "case_description": "Accessible to Inv1 & Viewer.",
            "case_reference": "CC-ACL-B",
            "investigation_purpose": "RBAC isolation verification",
        },
        headers=inv1_headers,
    ).json()["id"]
    case_c = client.post(
        "/api/investigations",
        json={
            "case_title": "Restricted Case C",
            "case_description": "Strictly private to Inv2 & Admin.",
            "case_reference": "CC-SECRET-C",
            "investigation_purpose": "RBAC isolation verification",
        },
        headers=inv2_headers,
    ).json()["id"]

    # Share Case A & Case B with Viewer; NEVER share Case C
    for cid in (case_a, case_b):
        client.post(
            f"/api/investigations/{cid}/members",
            json={"user_id": viewer["id"], "permission": "VIEWER"},
            headers=inv1_headers,
        )

    # Shared across all 3 cases (Case A, B, C)
    for cid, uid in ((case_a, inv1["id"]), (case_b, inv1["id"]), (case_c, inv2["id"])):
        _add_evidence(
            db_session,
            investigation_id=cid,
            created_by=uid,
            evidence_type="DOMAIN",
            source_name="dns",
            indicator="tri-case.example",
            data={"records": {"A": ["198.51.100.88"]}},
        )

    # Shared ONLY between Case B and Case C (Inv1 & Viewer have Case B only, NOT Case C!)
    for cid, uid in ((case_b, inv1["id"]), (case_c, inv2["id"])):
        _add_evidence(
            db_session,
            investigation_id=cid,
            created_by=uid,
            evidence_type="DOMAIN",
            source_name="rdap",
            indicator="restricted-bc.example",
            data={"ldh_name": "restricted-bc.example"},
        )

    # Inv1 & Viewer MUST see tri-case.example (+ its extracted telemetry IP 198.51.100.88) with count=2 ONLY, zero leakage of Case C
    for hdrs in (inv1_headers, viewer_headers):
        lst = client.get("/api/cross-case/indicators", headers=hdrs).json()
        assert lst["summary"]["accessible_investigations_count"] == 2
        assert lst["total"] == 2
        by_val_user = {item["normalized_value"]: item for item in lst["items"]}
        assert set(by_val_user.keys()) == {"tri-case.example", "198.51.100.88"}
        row = by_val_user["tri-case.example"]
        assert row["investigation_count"] == 2
        case_refs = {inv["case_reference"] for inv in row["investigations"]}
        assert case_refs == {"CC-ACL-A", "CC-ACL-B"}
        assert "CC-SECRET-C" not in str(lst)
        assert "restricted-bc.example" not in str(lst)

        # restricted-bc.example only exists in 1 accessible case -> MUST NOT be exposed!
        det_hidden = client.get(
            "/api/cross-case/indicator-detail",
            params={"indicator_type": "DOMAIN", "normalized_value": "restricted-bc.example"},
            headers=hdrs,
        )
        assert det_hidden.status_code == 404

        # Explicit case_c queries return 403
        assert (
            client.get(
                f"/api/cross-case/investigations/{case_c}/shared", headers=hdrs
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/cross-case/indicators?investigation_id={case_c}", headers=hdrs
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/cross-case/graph?investigation_id={case_c}", headers=hdrs
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/cross-case/export?investigation_id={case_c}", headers=hdrs
            ).status_code
            == 403
        )

        # Graph & export leak zero Case C info
        gr = client.get("/api/cross-case/graph", headers=hdrs).json()
        assert "CC-SECRET-C" not in str(gr)
        exp = client.get("/api/cross-case/export", headers=hdrs)
        assert exp.status_code == 200
        assert "CC-SECRET-C" not in exp.text
        assert "restricted-bc.example" not in exp.text

    # Inv2 has access to ONLY Case C -> 0 cross-case matches
    inv2_sum = client.get("/api/cross-case/summary", headers=inv2_headers).json()
    assert inv2_sum["accessible_investigations_count"] == 1
    assert inv2_sum["shared_indicators_count"] == 0

    # Admin sees all 3 cases and all cross-case overlaps (including extracted telemetry IP)
    adm_lst = client.get("/api/cross-case/indicators", headers=admin_headers).json()
    assert adm_lst["summary"]["accessible_investigations_count"] == 3
    assert adm_lst["total"] == 3
    by_val = {item["normalized_value"]: item for item in adm_lst["items"]}
    assert set(by_val.keys()) == {"tri-case.example", "198.51.100.88", "restricted-bc.example"}
    assert by_val["tri-case.example"]["investigation_count"] == 3
    assert by_val["restricted-bc.example"]["investigation_count"] == 2

    actions = set(db_session.scalars(select(AuditLog.action)).all())
    assert "EXPORT_CROSS_CASE_INTELLIGENCE" in actions
