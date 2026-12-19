from datetime import datetime, timedelta, timezone
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect, select, text

from app.core.security import hash_password
from app.db.base import Base
from app.models.audit_log import AuditLog
from app.models.correlation import CorrelationRelationship, CorrelationReviewHistory
from app.models.enums import (
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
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
    payload = login.json()
    return payload["user"], payload["access_token"]


def _create_admin(db_session, email: str = "phaseb_admin@example.com") -> User:
    admin = User(
        full_name="PhaseB Admin",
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
    ch = compute_content_hash(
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
        content_hash=ch,
        previous_chain_hash=prev_hash,
        chain_hash=GENESIS_CHAIN_HASH,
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


def test_confidence_corroboration_single_provider_guard_freshness_and_conflicts(
    client, db_session
) -> None:
    owner, token = _register_and_login(
        client, "Conf Analyst", "conf_engine@example.com", "Password1234"
    )
    headers = {"Authorization": f"Bearer {token}"}

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Phase B Confidence Engine Case",
            "case_description": "Verify reliability, corroboration, freshness, and conflicts.",
            "case_reference": "PHASEB-CONF-01",
            "investigation_purpose": "Authorized Phase B confidence testing",
        },
        headers=headers,
    ).json()["id"]

    now = datetime.now(timezone.utc)

    # 1. Two independent underlying providers (dns + rdap), fresh, no CDN/conflict -> MATCHING_INDICATOR
    _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://primary-a.example",
        original_indicator="primary-a.example",
        data={"records": {"A": ["198.51.100.20"], "NS": ["ns1.custom-auth.example"]}},
        collected_at=now,
    )
    _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="rdap",
        source_reference="https://rdap.org/domain/primary-b.example",
        original_indicator="primary-b.example",
        data={"nameservers": ["ns1.custom-auth.example"]},
        collected_at=now,
    )

    # 2. Multiple modules from ONE underlying provider (virustotal + virustotal_v3) on same hash -> corroboration_count == 1 -> UNVERIFIED_LEAD
    same_provider_hash = "b" * 64
    _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="FILE_HASH",
        source_name="virustotal",
        source_reference="https://www.virustotal.com/gui/file/b",
        original_indicator=same_provider_hash,
        data={"matched": True},
        collected_at=now,
    )
    _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="FILE_HASH",
        source_name="virustotal_v3",
        source_reference="https://www.virustotal.com/api/v3/files/b",
        original_indicator=same_provider_hash,
        data={"matched": True},
        collected_at=now,
    )

    # 3. Stale DNS evidence (120 days old) + shared CDN IP -> STALE + UNVERIFIED_LEAD (and evidence retained)
    stale_ts = now - timedelta(days=120)
    stale_ev1 = _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://stale-one.example",
        original_indicator="stale-one.example",
        data={"records": {"A": ["104.16.55.10"]}},
        collected_at=stale_ts,
    )
    _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="rdap",
        source_reference="https://rdap.org/domain/stale-two.example",
        original_indicator="stale-two.example",
        data={"ip": "104.16.55.10"},
        collected_at=stale_ts,
    )

    # 4. Failed / no-match source record
    failed_hash = "c" * 64
    _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="FILE_HASH",
        source_name="urlhaus",
        source_reference="https://urlhaus.abuse.ch/api/",
        original_indicator=failed_hash,
        data={},
        lookup_status="NO_MATCH",
        collected_at=now,
    )
    _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="FILE_HASH",
        source_name="threatfox",
        source_reference="https://threatfox.abuse.ch/api/",
        original_indicator=failed_hash,
        data={},
        lookup_status="UNAVAILABLE",
        collected_at=now,
    )

    run = client.post(f"/api/investigations/{case_id}/correlations/run", headers=headers)
    assert run.status_code == 200, run.text

    listed = client.get(f"/api/investigations/{case_id}/correlations", headers=headers)
    assert listed.status_code == 200, listed.text
    items = listed.json()["items"]

    # Check source-reliability policy endpoint
    pol = client.get(
        f"/api/investigations/{case_id}/correlations/source-reliability", headers=headers
    )
    assert pol.status_code == 200, pol.text
    assert len(pol.json()["freshness_policies"]) >= 4
    assert len(pol.json()["observed_sources"]) >= 3

    rel_dns = next(r for r in items if r["rule_id"] == "RULE_DNS_MATCH")
    assert rel_dns["confidence_label"] == EvidenceConfidenceLabel.MATCHING_INDICATOR.value
    assert (
        rel_dns["effective_confidence_label"]
        == EvidenceConfidenceLabel.MATCHING_INDICATOR.value
    )
    assert rel_dns["corroboration_count"] == 2
    assert rel_dns["freshness_status"] == FreshnessStatus.FRESH.value
    assert rel_dns["conflict_status"] == ConflictStatus.NO_CONFLICT.value
    assert len(rel_dns["confidence_explanation"]) >= 3

    rel_same_provider = next(
        r
        for r in items
        if r["rule_id"] == "RULE_FILE_HASH_MATCH"
        and r["source_indicator"] == same_provider_hash
    )
    assert rel_same_provider["corroboration_count"] == 1
    assert (
        rel_same_provider["confidence_label"]
        == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    )

    rel_stale = next(
        r for r in items if "stale-one.example" in {r["source_indicator"], r["target_indicator"]}
    )
    assert rel_stale["freshness_status"] == FreshnessStatus.STALE.value
    assert rel_stale["confidence_label"] == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    # Stale evidence must still be retained in DB
    assert db_session.get(EvidenceRecord, stale_ev1.id) is not None

    rel_failed = next(
        r
        for r in items
        if r["rule_id"] == "RULE_FILE_HASH_MATCH" and r["source_indicator"] == failed_hash
    )
    assert rel_failed["confidence_label"] == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    assert rel_failed["conflict_status"] == ConflictStatus.INCOMPLETE_DATA.value
    # Confirming relationship with only NO_MATCH/UNAVAILABLE evidence is blocked
    bad_confirm = client.patch(
        f"/api/investigations/{case_id}/correlations/{rel_failed['id']}/review",
        json={
            "review_status": "CONFIRMED",
            "review_notes": "Attempting confirmation without positive source data.",
        },
        headers=headers,
    )
    assert bad_confirm.status_code == 422
    assert bad_confirm.json()["error"]["code"] == "INSUFFICIENT_PRIMARY_EVIDENCE"

    # Confirm valid primary relationship (rel_dns) -> effective becomes VERIFIED, calculated stays MATCHING_INDICATOR
    confirmed = client.patch(
        f"/api/investigations/{case_id}/correlations/{rel_dns['id']}/review",
        json={
            "review_status": "CONFIRMED",
            "review_notes": "Confirmed matching custom nameserver delegation across DNS and RDAP.",
        },
        headers=headers,
    )
    assert confirmed.status_code == 200, confirmed.text
    c_body = confirmed.json()
    assert c_body["confidence_label"] == EvidenceConfidenceLabel.MATCHING_INDICATOR.value
    assert c_body["effective_confidence_label"] == EvidenceConfidenceLabel.VERIFIED.value

    # Now introduce CONFLICTING DNS values for primary-a.example and trigger re-evaluation!
    _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="shodan_internetdb",
        source_reference="https://internetdb.shodan.io/primary-a.example",
        original_indicator="primary-a.example",
        data={"records": {"NS": ["ns9.conflicting-ns.example"]}},
        collected_at=now,
    )
    re_eval = client.post(
        f"/api/investigations/{case_id}/correlations/re-evaluate", headers=headers
    )
    assert re_eval.status_code == 200, re_eval.text

    detail_after = client.get(
        f"/api/investigations/{case_id}/correlations/{rel_dns['id']}", headers=headers
    ).json()
    assert detail_after["conflict_status"] == ConflictStatus.CONFLICT_DETECTED.value
    # Downgraded effective confidence when conflict introduced after confirmation
    assert (
        detail_after["effective_confidence_label"]
        == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    )
    assert (
        detail_after["confidence_label"]
        == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    )

    conflicts_res = client.get(
        f"/api/investigations/{case_id}/correlations/{rel_dns['id']}/conflicts",
        headers=headers,
    )
    assert conflicts_res.status_code == 200, conflicts_res.text
    assert conflicts_res.json()["total"] >= 1


def test_analyst_review_governance_history_audit_and_rbac(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    owner, owner_token = _register_and_login(
        client, "Gov Owner", "gov_owner@example.com", "Password1234"
    )
    outsider, outsider_token = _register_and_login(
        client, "Gov Outsider", "gov_out@example.com", "Password1234"
    )
    viewer, viewer_token = _register_and_login(
        client, "Gov Viewer", "gov_view@example.com", "Password1234"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )

    h_owner = {"Authorization": f"Bearer {owner_token}"}
    h_out = {"Authorization": f"Bearer {outsider_token}"}
    h_view = {"Authorization": f"Bearer {viewer_token}"}

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Governance Audit Case",
            "case_description": "Verify mandatory reason, immutable history, and RBAC.",
            "case_reference": "PHASEB-GOV-01",
            "investigation_purpose": "Authorized review governance testing",
        },
        headers=h_owner,
    ).json()["id"]

    client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": viewer["id"], "permission": "VIEWER"},
        headers=h_owner,
    )

    ev1 = _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://gov1.example",
        original_indicator="gov1.example",
        data={"records": {"A": ["198.51.100.77"]}},
    )
    ev2 = _add_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="rdap",
        source_reference="https://rdap.org/domain/gov2.example",
        original_indicator="gov2.example",
        data={"ip": "198.51.100.77"},
    )

    run = client.post(f"/api/investigations/{case_id}/correlations/run", headers=h_owner)
    assert run.status_code == 200
    rel_id = client.get(
        f"/api/investigations/{case_id}/correlations", headers=h_owner
    ).json()["items"][0]["id"]

    # Invalid relationship ID -> 404
    assert (
        client.patch(
            f"/api/investigations/{case_id}/correlations/999999/review",
            json={
                "review_status": "CONFIRMED",
                "review_notes": "Valid reason length over ten characters.",
            },
            headers=h_owner,
        ).status_code
        == 404
    )

    # Reason validation: empty, whitespace-only, <10 chars, and padded <10 non-whitespace chars
    for bad_reason in [None, "", "   \t\n  ", "short", "a b c d e      "]:
        bad = client.patch(
            f"/api/investigations/{case_id}/correlations/{rel_id}/review",
            json={"review_status": "CONFIRMED", "review_notes": bad_reason},
            headers=h_owner,
        )
        assert bad.status_code == 422, bad.text
        assert bad.json()["error"]["code"] == "INVALID_REVIEW_REASON"

    # Cross-case / unauthorized / VIEWER rejected with 403
    assert (
        client.patch(
            f"/api/investigations/{case_id}/correlations/{rel_id}/review",
            json={
                "review_status": "CONFIRMED",
                "review_notes": "Unauthorized user attempting approval.",
            },
            headers=h_out,
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/investigations/{case_id}/correlations/{rel_id}/review",
            json={
                "review_status": "CONFIRMED",
                "review_notes": "Viewer attempting unauthorized confirmation.",
            },
            headers=h_view,
        ).status_code
        == 403
    )

    # 1st decision: Confirm with valid >=10-char reason
    confirm_res = client.patch(
        f"/api/investigations/{case_id}/correlations/{rel_id}/review",
        json={
            "review_status": "CONFIRMED",
            "review_notes": "Confirmed shared non-CDN IP across DNS and RDAP records.",
        },
        headers=h_owner,
    )
    assert confirm_res.status_code == 200, confirm_res.text
    assert (
        confirm_res.json()["effective_confidence_label"]
        == EvidenceConfidenceLabel.VERIFIED.value
    )
    assert confirm_res.json()["reviewed_at"] is not None

    # Duplicate identical review submission rejected with 409
    dup_res = client.patch(
        f"/api/investigations/{case_id}/correlations/{rel_id}/review",
        json={
            "review_status": "CONFIRMED",
            "review_notes": "Confirmed shared non-CDN IP across DNS and RDAP records.",
        },
        headers=h_owner,
    )
    assert dup_res.status_code == 409, dup_res.text
    assert dup_res.json()["error"]["code"] == "DUPLICATE_REVIEW_SUBMISSION"

    # 2nd decision: Reject as false link -> preserves relationship, original evidence, and full history!
    reject_res = client.patch(
        f"/api/investigations/{case_id}/correlations/{rel_id}/review",
        json={
            "review_status": "DISMISSED_FALSE_LINK",
            "review_notes": "Rejected after further ASN check revealed shared regional hosting.",
        },
        headers=h_owner,
    )
    assert reject_res.status_code == 200, reject_res.text
    assert reject_res.json()["review_status"] == CorrelationReviewStatus.DISMISSED_FALSE_LINK.value
    assert (
        reject_res.json()["effective_confidence_label"]
        == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    )

    # Relationship and original evidence remain intact
    assert db_session.get(CorrelationRelationship, rel_id) is not None
    assert db_session.get(EvidenceRecord, ev1.id) is not None
    assert db_session.get(EvidenceRecord, ev2.id) is not None

    # Review history retains BOTH decisions immutably in UTC
    hist_res = client.get(
        f"/api/investigations/{case_id}/correlations/{rel_id}/review-history",
        headers=h_view,
    )
    assert hist_res.status_code == 200, hist_res.text
    hist_items = hist_res.json()["items"]
    assert len(hist_items) == 2
    assert hist_items[0]["new_review_status"] == "DISMISSED_FALSE_LINK"
    assert hist_items[0]["previous_review_status"] == "CONFIRMED"
    assert hist_items[1]["new_review_status"] == "CONFIRMED"
    assert hist_items[1]["previous_review_status"] == "PENDING_REVIEW"
    assert sorted(hist_items[0]["supporting_evidence_ids"]) == sorted([ev1.id, ev2.id])

    # Audit log entries created with rationale
    audit_entries = list(
        db_session.scalars(
            select(AuditLog).where(
                AuditLog.action == "REVIEW_CORRELATION_RELATIONSHIP",
                AuditLog.resource_id == str(rel_id),
            )
        ).all()
    )
    assert len(audit_entries) == 2
    assert all("reason" in (a.details or {}) for a in audit_entries)


def test_alembic_phase_b_upgrade_and_downgrade_isolated(tmp_path: Path) -> None:
    backend_dir = Path(__file__).resolve().parents[1]
    alembic_ini = backend_dir / "alembic.ini"
    iso_db = tmp_path / "phase_b_isolated.db"
    iso_url = f"sqlite:///{iso_db.as_posix()}"

    cfg = Config(str(alembic_ini))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", iso_url)

    # Upgrade to 0001_initial, insert legacy correlation row, then upgrade to 0002_phase_b
    command.upgrade(cfg, "0001_initial")
    eng = create_engine(iso_url, future=True)
    try:
        with eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (full_name, email, password_hash, role, is_active, created_at, updated_at) "
                    "VALUES ('Mig User', 'mig@example.com', 'h', 'INVESTIGATOR', 1, '2026-12-19 00:00:00', '2026-12-19 00:00:00')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO investigations (case_title, case_description, case_reference, investigation_purpose, status, created_by, created_at, updated_at) "
                    "VALUES ('Mig Case', 'Desc', 'MIG-01', 'Testing', 'ACTIVE', 1, '2026-12-19 00:00:00', '2026-12-19 00:00:00')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO correlation_runs (investigation_id, initiated_by, status, evidence_count, relationships_found, warnings_found, summary, created_at) "
                    "VALUES (1, 1, 'COMPLETED', 2, 1, 0, 'Summary', '2026-12-19 00:00:00')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO correlation_relationships (run_id, investigation_id, relationship_key, rule_id, rule_name, source_evidence_ids, target_evidence_ids, source_indicator, target_indicator, matching_attributes, source_references, collection_timestamps, confidence, score_components, explanation, limitations, review_status, created_at, updated_at) "
                    "VALUES (1, 1, 'key1', 'RULE_SHARED_IP', 'Shared IP', '[1]', '[2]', 'a.example', 'b.example', '{}', '[]', '[]', 'HIGH', '{}', 'Exp', 'Lim', 'PENDING_REVIEW', '2026-12-19 00:00:00', '2026-12-19 00:00:00')"
                )
            )
    finally:
        eng.dispose()

    command.upgrade(cfg, "head")
    eng2 = create_engine(iso_url, future=True)
    try:
        with eng2.connect() as conn:
            assert "correlation_review_history" in inspect(eng2).get_table_names()
            row = conn.execute(
                text(
                    "SELECT confidence_label, effective_confidence_label FROM correlation_relationships WHERE relationship_key = 'key1'"
                )
            ).fetchone()
            assert row is not None
            assert row[0] == "MATCHING_INDICATOR"
            assert row[1] == "MATCHING_INDICATOR"
            diffs = compare_metadata(MigrationContext.configure(conn), Base.metadata)
            assert diffs == [], f"Unexpected schema diffs after Phase B upgrade: {diffs}"
    finally:
        eng2.dispose()

    # Verify clean downgrade back to 0001_initial and re-upgrade
    command.downgrade(cfg, "0001_initial")
    eng3 = create_engine(iso_url, future=True)
    try:
        assert "correlation_review_history" not in inspect(eng3).get_table_names()
    finally:
        eng3.dispose()

    command.upgrade(cfg, "head")
