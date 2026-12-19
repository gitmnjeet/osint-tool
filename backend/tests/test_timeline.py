from datetime import datetime, timedelta, timezone

from app.core.security import hash_password
from app.models.enums import UserRole
from app.models.evidence import EvidenceRecord
from app.models.osint_lookup import OsintLookup, OsintLookupResult, OsintRawResponse
from app.models.user import User
from app.services.evidence_hash import GENESIS_CHAIN_HASH, compute_chain_hash, compute_content_hash


def _register_and_login(client, full_name: str, email: str, role: UserRole, db_session):
    user = User(
        full_name=full_name,
        email=email,
        password_hash=hash_password("Password1234"),
        role=role.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)

    resp = client.post("/api/auth/login", json={"email": email, "password": "Password1234"})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    client.cookies.clear()
    return user, {"Authorization": f"Bearer {token}"}


def _add_chained_evidence(
    db_session,
    *,
    investigation_id: int,
    created_by: int,
    evidence_type: str,
    source_name: str,
    indicator: str,
    data: dict,
    created_at: datetime,
    lookup_status: str = "SUCCESS",
    record_category: str = "OBSERVATION",
):
    from sqlalchemy import select

    last = db_session.scalar(
        select(EvidenceRecord)
        .where(EvidenceRecord.investigation_id == investigation_id)
        .order_by(EvidenceRecord.id.desc())
        .limit(1)
    )
    prev_hash = last.chain_hash if last else GENESIS_CHAIN_HASH
    payload = {"lookup_status": lookup_status, "indicator": indicator, "data": data}
    ch = compute_content_hash(
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=f"{source_name}://{indicator}",
        original_indicator=indicator,
        normalized_data=payload,
        collected_at_utc=created_at,
        created_by=created_by,
    )
    rec = EvidenceRecord(
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=f"{source_name}://{indicator}",
        original_indicator=indicator,
        normalized_data=payload,
        collected_at_utc=created_at,
        created_by=created_by,
        content_hash=ch,
        previous_chain_hash=prev_hash,
        chain_hash=GENESIS_CHAIN_HASH,
        record_category=record_category,
        lookup_status=lookup_status,
        created_at=created_at,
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


def test_timeline_event_retrieval_ordering_utc_and_no_duplicates(client, db_session):
    admin, admin_hdrs = _register_and_login(
        client, "Timeline Admin", "tl-admin@example.com", UserRole.ADMIN, db_session
    )
    inv_owner, owner_hdrs = _register_and_login(
        client, "Timeline Owner", "tl-owner@example.com", UserRole.INVESTIGATOR, db_session
    )
    viewer, _ = _register_and_login(
        client, "Timeline Viewer", "tl-viewer@example.com", UserRole.VIEWER, db_session
    )

    # Create investigation -> INVESTIGATION_CREATED audit event
    c_resp = client.post(
        "/api/investigations",
        json={
            "case_title": "Timeline Reconstruction Case",
            "case_description": "Verify end-to-end chronological timeline events across modules.",
            "case_reference": "TL-CASE-01",
            "investigation_purpose": "Authorized Phase E timeline verification test.",
        },
        headers=owner_hdrs,
    )
    assert c_resp.status_code == 201, c_resp.text
    inv_id = c_resp.json()["id"]

    # Update status & assign member -> INVESTIGATION_STATUS_CHANGED & MEMBER_ASSIGNED
    assert (
        client.put(
            f"/api/investigations/{inv_id}",
            json={"status": "IN_REVIEW"},
            headers=owner_hdrs,
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/investigations/{inv_id}/members",
            json={"user_id": viewer.id, "permission": "VIEWER"},
            headers=owner_hdrs,
        ).status_code
        == 200
    )

    # Persist OSINT lookup, results (SUCCESS + TIMEOUT), and Raw Response with identical naive timestamp edge case
    fixed_naive = datetime(2026, 12, 18, 10, 0, 0)
    lk = OsintLookup(
        investigation_id=inv_id,
        identifier_type="DOMAIN",
        original_value="timeline.example",
        normalized_value="timeline.example",
        requested_sources=["dns", "rdap"],
        saved_to_investigation=True,
        initiated_by=inv_owner.id,
        created_at=fixed_naive,
    )
    db_session.add(lk)
    db_session.flush()

    res_ok = OsintLookupResult(
        lookup_id=lk.id,
        investigation_id=inv_id,
        source_name="dns",
        indicator="timeline.example",
        lookup_status="SUCCESS",
        collected_at_utc=fixed_naive,
        source_reference="dns://timeline.example",
        normalized_data={"records": {"A": ["198.51.100.77"]}},
    )
    res_to = OsintLookupResult(
        lookup_id=lk.id,
        investigation_id=inv_id,
        source_name="rdap",
        indicator="timeline.example",
        lookup_status="TIMEOUT",
        collected_at_utc=fixed_naive,
        source_reference="rdap://timeline.example",
        normalized_data={},
        error_message="Upstream RDAP timed out",
    )
    db_session.add_all([res_ok, res_to])
    db_session.flush()

    raw_row = OsintRawResponse(
        osint_result_id=res_ok.id,
        lookup_id=lk.id,
        investigation_id=inv_id,
        case_reference="TL-CASE-01",
        provider_name="dns",
        connector_name="DnsConnector",
        lookup_type="DOMAIN",
        lookup_status="SUCCESS",
        lookup_timestamp_utc=fixed_naive,
        response_format="JSON",
        content_type="application/json",
        http_status_code=200,
        raw_body='{"A":["198.51.100.77"]}',
        response_sha256="a" * 64,
        original_byte_size=24,
        stored_byte_size=24,
        is_truncated=False,
        request_metadata={"authorization": "secret-should-redact"},
    )
    db_session.add(raw_row)
    db_session.commit()

    # Evidence records (2 observations sharing IP -> correlation triggers!)
    _add_chained_evidence(
        db_session,
        investigation_id=inv_id,
        created_by=inv_owner.id,
        evidence_type="DOMAIN",
        source_name="dns",
        indicator="alpha.example",
        data={"records": {"A": ["198.51.100.77"]}},
        created_at=datetime(2026, 12, 18, 11, 0, 0, tzinfo=timezone.utc),
    )
    _add_chained_evidence(
        db_session,
        investigation_id=inv_id,
        created_by=inv_owner.id,
        evidence_type="DOMAIN",
        source_name="rdap",
        indicator="beta.example",
        data={"records": {"A": ["198.51.100.77"]}},
        created_at=datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc),
    )

    # Verify ledger + checkpoint + verify checkpoint + correlations + review + report + GraphML export
    assert client.post(f"/api/investigations/{inv_id}/evidence/verify", headers=owner_hdrs).status_code == 200
    cp_resp = client.post(
        f"/api/investigations/{inv_id}/evidence/checkpoints",
        json={"notes": "Pre-correlation checkpoint"},
        headers=owner_hdrs,
    )
    assert cp_resp.status_code == 201, cp_resp.text

    run_resp = client.post(f"/api/investigations/{inv_id}/correlations/run", headers=owner_hdrs)
    assert run_resp.status_code == 200, run_resp.text

    rels = client.get(f"/api/investigations/{inv_id}/correlations", headers=owner_hdrs).json()["items"]
    assert len(rels) >= 1
    rel_id = rels[0]["id"]

    rev_resp = client.patch(
        f"/api/investigations/{inv_id}/correlations/{rel_id}/review",
        json={
            "review_status": "CONFIRMED",
            "review_notes": "Verified independent DNS and RDAP records resolve identically.",
        },
        headers=admin_hdrs,
    )
    assert rev_resp.status_code == 200, rev_resp.text

    rpt_resp = client.post(
        f"/api/investigations/{inv_id}/reports",
        json={"title": "Phase E Timeline Report", "analyst_notes": "Chronological review complete."},
        headers=owner_hdrs,
    )
    assert rpt_resp.status_code == 201, rpt_resp.text

    gml_resp = client.get(f"/api/investigations/{inv_id}/graph/export/graphml", headers=owner_hdrs)
    assert gml_resp.status_code == 200

    # Fetch full timeline ascending
    tl_asc = client.get(
        f"/api/investigations/{inv_id}/timeline?sort_order=asc&page_size=100",
        headers=owner_hdrs,
    )
    assert tl_asc.status_code == 200, tl_asc.text
    body = tl_asc.json()
    items = body["items"]
    summary = body["summary"]

    # Every category populated
    for cat in ("INVESTIGATION", "EVIDENCE", "OSINT", "CORRELATION", "ANALYST_ACTIVITY"):
        assert summary["events_by_category"][cat] >= 1

    # No duplicate INVESTIGATION_CREATED or EVIDENCE_VERIFIED or CORRELATION_CREATED
    event_ids = [ev["event_id"] for ev in items]
    assert len(event_ids) == len(set(event_ids))
    assert sum(1 for ev in items if ev["event_type"] == "INVESTIGATION_CREATED") == 1
    assert sum(1 for ev in items if ev["event_type"] == "EVIDENCE_VERIFIED") == 1

    # Verify OSINT timeout & raw response events present with UTC timestamps
    etypes = {ev["event_type"] for ev in items}
    assert {
        "INVESTIGATION_CREATED",
        "INVESTIGATION_STATUS_CHANGED",
        "MEMBER_ASSIGNED",
        "OSINT_LOOKUP_INITIATED",
        "OSINT_LOOKUP_COMPLETED",
        "OSINT_LOOKUP_TIMEOUT",
        "RAW_RESPONSE_PRESERVED",
        "EVIDENCE_CREATED",
        "EVIDENCE_VERIFIED",
        "CHECKPOINT_CREATED",
        "CORRELATION_RUN_EXECUTED",
        "CORRELATION_CREATED",
        "RELATIONSHIP_CONFIRMED",
        "REPORT_GENERATED",
        "GRAPHML_EXPORTED",
    }.issubset(etypes)

    # Identical timestamp events are deterministically ordered and reversed cleanly in desc
    tl_desc = client.get(
        f"/api/investigations/{inv_id}/timeline?sort_order=desc&page_size=100",
        headers=owner_hdrs,
    ).json()
    assert [ev["event_id"] for ev in tl_desc["items"]] == list(reversed(event_ids))

    # Timestamps normalized to UTC and chronological ascending invariant holds
    parsed_ts = [datetime.fromisoformat(ev["timestamp_utc"].replace("Z", "+00:00")) for ev in items]
    assert all(ts.tzinfo is not None for ts in parsed_ts)
    assert parsed_ts == sorted(parsed_ts)


def test_timeline_filtering_pagination_and_event_detail(client, db_session):
    _, admin_hdrs = _register_and_login(
        client, "Filter Admin", "tl-f-admin@example.com", UserRole.ADMIN, db_session
    )
    owner, owner_hdrs = _register_and_login(
        client, "Filter Owner", "tl-f-owner@example.com", UserRole.INVESTIGATOR, db_session
    )

    c_resp = client.post(
        "/api/investigations",
        json={
            "case_title": "Filter & Pagination Case",
            "case_description": "Testing server-side timeline filters, actors, dates, and pages.",
            "case_reference": "TL-FLT-02",
            "investigation_purpose": "Authorized filter and pagination verification.",
        },
        headers=owner_hdrs,
    )
    inv_id = c_resp.json()["id"]

    # Admin updates status so there are 2 distinct actors (owner & admin)
    client.put(f"/api/investigations/{inv_id}", json={"status": "COMPLETED"}, headers=admin_hdrs)

    day1 = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)
    day2 = datetime(2026, 12, 15, 8, 0, 0, tzinfo=timezone.utc)
    ev1 = _add_chained_evidence(
        db_session,
        investigation_id=inv_id,
        created_by=owner.id,
        evidence_type="IP_ADDRESS",
        source_name="shodan_internetdb",
        indicator="203.0.113.10",
        data={"ip": "203.0.113.10"},
        created_at=day1,
    )
    _add_chained_evidence(
        db_session,
        investigation_id=inv_id,
        created_by=owner.id,
        evidence_type="IP_ADDRESS",
        source_name="rdap",
        indicator="203.0.113.11",
        data={"ip": "203.0.113.11"},
        created_at=day2,
    )

    # Filter by category=EVIDENCE
    ev_res = client.get(
        f"/api/investigations/{inv_id}/timeline?category=EVIDENCE",
        headers=owner_hdrs,
    ).json()
    assert ev_res["total"] == 2
    assert all(ev["category"] == "EVIDENCE" for ev in ev_res["items"])

    # Filter by event_type
    st_res = client.get(
        f"/api/investigations/{inv_id}/timeline?event_type=INVESTIGATION_STATUS_CHANGED",
        headers=owner_hdrs,
    ).json()
    assert st_res["total"] == 1
    assert st_res["items"][0]["actor_name"] == "Filter Admin"

    # Filter by date range (only day1 in window)
    rng_res = client.get(
        f"/api/investigations/{inv_id}/timeline?start_date=2026-12-09T00:00:00Z&end_date=2026-12-12T00:00:00Z",
        headers=owner_hdrs,
    ).json()
    assert rng_res["total"] == 1
    assert rng_res["items"][0]["event_id"] == f"evidence-{ev1.id}"

    # Invalid date range rejected cleanly
    bad_rng = client.get(
        f"/api/investigations/{inv_id}/timeline?start_date=2026-12-20T00:00:00Z&end_date=2026-12-10T00:00:00Z",
        headers=owner_hdrs,
    )
    assert bad_rng.status_code == 400

    # Pagination check
    p1 = client.get(
        f"/api/investigations/{inv_id}/timeline?page=1&page_size=2&sort_order=asc",
        headers=owner_hdrs,
    ).json()
    p2 = client.get(
        f"/api/investigations/{inv_id}/timeline?page=2&page_size=2&sort_order=asc",
        headers=owner_hdrs,
    ).json()
    assert p1["total"] == 4
    assert len(p1["items"]) == 2
    assert len(p2["items"]) == 2
    assert {e["event_id"] for e in p1["items"]}.isdisjoint({e["event_id"] for e in p2["items"]})

    # Event detail endpoint & navigation link check
    det = client.get(
        f"/api/investigations/{inv_id}/timeline/evidence-{ev1.id}",
        headers=owner_hdrs,
    )
    assert det.status_code == 200
    det_json = det.json()
    assert det_json["event"]["original_record_id"] == str(ev1.id)
    assert det_json["event"]["navigation"]["available"] is True
    assert f"evidenceId={ev1.id}" in det_json["event"]["navigation"]["route"]

    # Missing event returns 404
    assert (
        client.get(
            f"/api/investigations/{inv_id}/timeline/evidence-999999",
            headers=owner_hdrs,
        ).status_code
        == 404
    )


def test_timeline_rbac_and_cross_case_isolation(client, db_session):
    _, admin_hdrs = _register_and_login(
        client, "RBAC Admin", "tl-r-admin@example.com", UserRole.ADMIN, db_session
    )
    _, owner_hdrs = _register_and_login(
        client, "RBAC Owner", "tl-r-owner@example.com", UserRole.INVESTIGATOR, db_session
    )
    _, outsider_hdrs = _register_and_login(
        client, "RBAC Outsider", "tl-r-outsider@example.com", UserRole.INVESTIGATOR, db_session
    )
    viewer, viewer_hdrs = _register_and_login(
        client, "RBAC Viewer", "tl-r-viewer@example.com", UserRole.VIEWER, db_session
    )

    c1 = client.post(
        "/api/investigations",
        json={
            "case_title": "Restricted Case One",
            "case_description": "Timeline access restricted to owner, admin, and assigned viewer.",
            "case_reference": "TL-PRIV-1",
            "investigation_purpose": "Authorized Phase E RBAC verification test.",
        },
        headers=owner_hdrs,
    ).json()["id"]

    client.post(
        f"/api/investigations/{c1}/members",
        json={"user_id": viewer.id, "permission": "VIEWER"},
        headers=owner_hdrs,
    )

    # Unauthenticated rejected (401)
    assert client.get(f"/api/investigations/{c1}/timeline").status_code == 401

    # Outsider rejected (403) on both timeline list and event detail
    out_list = client.get(f"/api/investigations/{c1}/timeline", headers=outsider_hdrs)
    assert out_list.status_code == 403
    assert "TL-PRIV-1" not in out_list.text

    # Admin & Viewer permitted
    adm_tl = client.get(f"/api/investigations/{c1}/timeline", headers=admin_hdrs)
    assert adm_tl.status_code == 200
    first_eid = adm_tl.json()["items"][0]["event_id"]

    vw_tl = client.get(f"/api/investigations/{c1}/timeline", headers=viewer_hdrs)
    assert vw_tl.status_code == 200
    assert (
        client.get(
            f"/api/investigations/{c1}/timeline/{first_eid}",
            headers=viewer_hdrs,
        ).status_code
        == 200
    )

    # Outsider blocked from reading specific event detail too
    out_det = client.get(
        f"/api/investigations/{c1}/timeline/{first_eid}",
        headers=outsider_hdrs,
    )
    assert out_det.status_code == 403
    assert "TL-PRIV-1" not in out_det.text
