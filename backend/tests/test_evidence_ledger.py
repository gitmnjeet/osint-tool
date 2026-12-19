import csv
import hashlib
import io
import json
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from datetime import datetime, timezone

from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import hash_password
from app.db.base import Base
from app.db.session import build_engine
from app.models.audit_log import AuditLog
from app.models.enums import (
    IdentifierType,
    IntegrityStatus,
    OsintLookupStatus,
    UserRole,
)
from app.models.evidence import EvidenceRecord
from app.models.osint_lookup import OsintLookup, OsintLookupResult
from app.models.user import User
from app.services.evidence_hash import (
    GENESIS_CHAIN_HASH,
    canonicalize_evidence_content,
    compute_chain_hash,
    compute_content_hash,
)
from app.services.evidence_service import (
    create_evidence_from_osint,
    verify_investigation_evidence,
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


def _create_admin(db_session, email: str = "ev_admin@example.com") -> User:
    admin = User(
        full_name="Evidence Admin",
        email=email,
        password_hash=hash_password("AdminPass12345"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def _seed_osint_results(
    db_session,
    *,
    investigation_id: int,
    user_id: int,
    count: int = 3,
    include_failed: bool = False,
) -> list[OsintLookupResult]:
    lookup = OsintLookup(
        investigation_id=investigation_id,
        identifier_type=IdentifierType.DOMAIN.value,
        original_indicator="Example.COM",
        normalized_value="example.com",
        requested_sources=["dns", "rdap", "crtsh"],
        saved_to_investigation=True,
        initiated_by=user_id,
    ) if False else OsintLookup(
        investigation_id=investigation_id,
        identifier_type=IdentifierType.DOMAIN.value,
        original_value="Example.COM",
        normalized_value="example.com",
        requested_sources=["dns", "rdap", "crtsh"],
        saved_to_investigation=True,
        initiated_by=user_id,
    )
    db_session.add(lookup)
    db_session.flush()

    results = []
    sources = ["dns", "rdap", "crtsh", "github", "urlhaus"]
    for idx in range(count):
        res = OsintLookupResult(
            lookup_id=lookup.id,
            investigation_id=investigation_id,
            source_name=sources[idx % len(sources)],
            indicator=f"target-{idx}.example.com",
            lookup_status=OsintLookupStatus.SUCCESS.value,
            collected_at_utc=datetime(2026, 12, 18, 0, idx, 0, tzinfo=timezone.utc),
            source_reference=f"https://source.example/{idx}",
            normalized_data={"index": idx, "records": ["93.184.216.34"]},
        )
        db_session.add(res)
        results.append(res)

    if include_failed:
        failed = OsintLookupResult(
            lookup_id=lookup.id,
            investigation_id=investigation_id,
            source_name="threatfox",
            indicator="target.example.com",
            lookup_status=OsintLookupStatus.ERROR.value,
            collected_at_utc=datetime(2026, 12, 18, 0, 59, 0, tzinfo=timezone.utc),
            source_reference="https://threatfox-api.abuse.ch/api/v1/",
            normalized_data={},
            error_message="Simulated timeout",
        )
        db_session.add(failed)
        results.append(failed)

    db_session.commit()
    for r in results:
        db_session.refresh(r)
    return results


def test_deterministic_serialization_and_sha256_calculation() -> None:
    dt_aware = datetime(2026, 12, 18, 1, 2, 3, 123456, tzinfo=timezone.utc)
    dt_naive = datetime(2026, 12, 18, 1, 2, 3, 123456)

    c1 = canonicalize_evidence_content(
        investigation_id=10,
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://example.com",
        original_indicator="example.com",
        normalized_data={"b": 2, "a": {"z": 9, "y": 8}},
        collected_at_utc=dt_aware,
        created_by=5,
    )
    c2 = canonicalize_evidence_content(
        investigation_id=10,
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://example.com",
        original_indicator="example.com",
        normalized_data={"a": {"y": 8, "z": 9}, "b": 2},
        collected_at_utc=dt_naive,
        created_by=5,
    )
    assert c1 == c2

    expected_sha = hashlib.sha256(c1.encode("utf-8")).hexdigest()
    computed = compute_content_hash(
        investigation_id=10,
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://example.com",
        original_indicator="example.com",
        normalized_data={"a": {"y": 8, "z": 9}, "b": 2},
        collected_at_utc=dt_aware,
        created_by=5,
    )
    assert computed == expected_sha
    assert len(computed) == 64


def test_evidence_chain_creation_verification_and_failed_lookup_guard(client, db_session) -> None:
    owner, owner_token = _register_and_login(
        client, "Evidence Owner", "ev_owner@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {owner_token}"}

    case = client.post(
        "/api/investigations",
        json={
            "case_title": "Evidence Chain Case",
            "case_description": "Verifying SHA-256 hash chain evidence preservation.",
            "case_reference": "CASE-EV-001",
            "investigation_purpose": "Authorized digital evidence integrity verification",
        },
        headers=headers,
    ).json()
    case_id = case["id"]

    seeded = _seed_osint_results(db_session, investigation_id=case_id, user_id=owner["id"], count=3, include_failed=True)
    ok_results = seeded[:3]
    failed_result = seeded[3]

    # Failed OSINT lookups cannot be saved as evidence
    failed_resp = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": failed_result.id},
        headers=headers,
    )
    assert failed_resp.status_code == 400
    assert failed_resp.json()["error"]["code"] == "CANNOT_SAVE_FAILED_LOOKUP"

    # Create 3 linked evidence records
    ev1 = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": ok_results[0].id},
        headers=headers,
    )
    assert ev1.status_code == 201, ev1.text
    d1 = ev1.json()
    assert d1["previous_chain_hash"] == GENESIS_CHAIN_HASH
    assert d1["chain_hash"] == compute_chain_hash(
        investigation_id=case_id,
        evidence_id=d1["id"],
        content_hash=d1["content_hash"],
        previous_chain_hash=GENESIS_CHAIN_HASH,
    )

    # Duplicate save is rejected instead of overwriting
    dup = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": ok_results[0].id},
        headers=headers,
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "DUPLICATE_EVIDENCE"

    ev2 = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": ok_results[1].id},
        headers=headers,
    ).json()
    ev3 = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": ok_results[2].id},
        headers=headers,
    ).json()

    assert ev2["previous_chain_hash"] == d1["chain_hash"]
    assert ev3["previous_chain_hash"] == ev2["chain_hash"]

    # Paginated list and detail endpoints work
    listed = client.get(
        f"/api/investigations/{case_id}/evidence?page=1&page_size=2",
        headers=headers,
    )
    assert listed.status_code == 200
    assert listed.json()["total"] == 3
    assert len(listed.json()["items"]) == 2

    detail = client.get(
        f"/api/investigations/{case_id}/evidence/{ev2['id']}",
        headers=headers,
    )
    assert detail.status_code == 200
    assert detail.json()["chain_hash"] == ev2["chain_hash"]

    # Verify intact chain
    verify = client.post(
        f"/api/investigations/{case_id}/evidence/verify",
        headers=headers,
    )
    assert verify.status_code == 200
    assert verify.json()["verification_status"] == IntegrityStatus.INTACT.value
    assert verify.json()["first_failed_evidence_id"] is None

    # Verification history records the run
    history = client.get(
        f"/api/investigations/{case_id}/evidence/verification-history",
        headers=headers,
    )
    assert history.status_code == 200
    assert history.json()["total"] == 1


def test_tamper_detection_broken_chain_and_missing_record(client, db_session) -> None:
    owner, owner_token = _register_and_login(
        client, "Tamper Owner", "tamper_owner@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {owner_token}"}

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Tamper Detection Case",
            "case_description": "Testing content tampering, broken chain, and missing records.",
            "case_reference": "CASE-TAMP-01",
            "investigation_purpose": "Authorized cryptographic integrity verification test",
        },
        headers=headers,
    ).json()["id"]

    results = _seed_osint_results(db_session, investigation_id=case_id, user_id=owner["id"], count=3)
    created_ids = [
        client.post(
            f"/api/investigations/{case_id}/evidence",
            json={"osint_result_id": res.id},
            headers=headers,
        ).json()["id"]
        for res in results
    ]

    # 1. Modify content of record #2 directly in DB -> TAMPER_DETECTED
    rec2 = db_session.get(EvidenceRecord, created_ids[1])
    original_data = dict(rec2.normalized_data)
    rec2.normalized_data = {"tampered": True}
    db_session.commit()

    v_tamper = client.post(
        f"/api/investigations/{case_id}/evidence/verify",
        headers=headers,
    )
    assert v_tamper.status_code == 200
    assert v_tamper.json()["verification_status"] == IntegrityStatus.TAMPER_DETECTED.value
    assert v_tamper.json()["first_failed_evidence_id"] == created_ids[1]

    # Verify the service did NOT auto-repair altered content
    db_session.refresh(rec2)
    assert rec2.normalized_data == {"tampered": True}

    # Restore content, then break previous_chain_hash link -> CHAIN_BROKEN
    rec2.normalized_data = original_data
    orig_prev = rec2.previous_chain_hash
    rec2.previous_chain_hash = "f" * 64
    db_session.commit()

    v_broken = client.post(
        f"/api/investigations/{case_id}/evidence/verify",
        headers=headers,
    )
    assert v_broken.status_code == 200
    assert v_broken.json()["verification_status"] == IntegrityStatus.CHAIN_BROKEN.value
    assert v_broken.json()["first_failed_evidence_id"] == created_ids[1]

    # Restore link, then delete middle record #2 -> missing record detected as CHAIN_BROKEN
    rec2.previous_chain_hash = orig_prev
    db_session.commit()
    db_session.delete(rec2)
    db_session.commit()

    v_missing_mid = client.post(
        f"/api/investigations/{case_id}/evidence/verify",
        headers=headers,
    )
    assert v_missing_mid.status_code == 200
    assert v_missing_mid.json()["verification_status"] == IntegrityStatus.CHAIN_BROKEN.value
    assert v_missing_mid.json()["first_failed_evidence_id"] == created_ids[2]


def test_evidence_authz_viewer_readonly_audit_and_exports(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    owner, owner_token = _register_and_login(client, "Owner", "ev_own@example.com", "Password123")
    _, outsider_token = _register_and_login(
        client, "Outsider", "ev_out@example.com", "Password123"
    )
    viewer, viewer_token = _register_and_login(
        client, "Viewer", "ev_view@example.com", "Password123"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Export & AuthZ Case",
            "case_description": "Testing RBAC and JSON/CSV/PDF evidence exports.",
            "case_reference": "CASE-EXP-001",
            "investigation_purpose": "Authorized evidence export and access verification",
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    ).json()["id"]

    client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": viewer["id"], "permission": "VIEWER"},
        headers={"Authorization": f"Bearer {owner_token}"},
    )

    results = _seed_osint_results(db_session, investigation_id=case_id, user_id=owner["id"], count=2)

    # Outsider cannot create or read evidence
    assert (
        client.post(
            f"/api/investigations/{case_id}/evidence",
            json={"osint_result_id": results[0].id},
            headers={"Authorization": f"Bearer {outsider_token}"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/investigations/{case_id}/evidence",
            headers={"Authorization": f"Bearer {outsider_token}"},
        ).status_code
        == 403
    )

    # VIEWER cannot create evidence (403)
    assert (
        client.post(
            f"/api/investigations/{case_id}/evidence",
            json={"osint_result_id": results[0].id},
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 403
    )

    # Owner creates evidence
    ev = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": results[0].id},
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert ev.status_code == 201

    # VIEWER can read, verify, and export
    assert (
        client.get(
            f"/api/investigations/{case_id}/evidence",
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/investigations/{case_id}/evidence/verify",
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 200
    )

    # JSON export
    json_exp = client.get(
        f"/api/investigations/{case_id}/evidence/export?format=json",
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert json_exp.status_code == 200
    exp_data = json.loads(json_exp.content.decode("utf-8"))
    assert exp_data["export_metadata"]["investigation_reference"] == "CASE-EXP-001"
    assert exp_data["export_metadata"]["integrity_verification_status"] == "INTACT"
    assert len(exp_data["evidence_records"]) == 1

    # CSV export
    csv_exp = client.get(
        f"/api/investigations/{case_id}/evidence/export?format=csv",
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert csv_exp.status_code == 200
    rows = list(csv.reader(io.StringIO(csv_exp.content.decode("utf-8"))))
    assert len(rows) == 2
    assert rows[1][1] == "CASE-EXP-001"

    # PDF export
    pdf_exp = client.get(
        f"/api/investigations/{case_id}/evidence/export?format=pdf",
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert pdf_exp.status_code == 200
    assert pdf_exp.headers["content-type"] == "application/pdf"
    assert pdf_exp.content.startswith(b"%PDF-")

    # Audit logs recorded
    actions = set(db_session.scalars(select(AuditLog.action)).all())
    assert "CREATE_EVIDENCE" in actions
    assert "VERIFY_EVIDENCE_LEDGER" in actions
    assert "EXPORT_EVIDENCE_LEDGER" in actions


def test_concurrent_evidence_creation_maintains_linear_chain(tmp_path) -> None:
    db_file = tmp_path / "concurrent_evidence.db"
    conc_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(conc_engine, "connect")
    def _fk(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=conc_engine)
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=conc_engine)

    with SessionFactory() as setup_db:
        user = User(
            full_name="Concurrent User",
            email="conc@example.com",
            password_hash=hash_password("Password123"),
            role=UserRole.INVESTIGATOR.value,
            is_active=True,
        )
        setup_db.add(user)
        setup_db.flush()

        from app.models.investigation import Investigation

        inv = Investigation(
            case_title="Concurrency Test Case",
            case_description="Verifying thread-safe linear hash chain creation.",
            case_reference="CASE-CONC-01",
            investigation_purpose="Authorized concurrency safety verification test",
            status="ACTIVE",
            created_by=user.id,
        )
        setup_db.add(inv)
        setup_db.flush()

        results = _seed_osint_results(
            setup_db, investigation_id=inv.id, user_id=user.id, count=5
        )
        user_id = user.id
        inv_id = inv.id
        result_ids = [r.id for r in results]

    def worker(osint_result_id: int) -> int:
        with SessionFactory() as thread_db:
            actor = thread_db.get(User, user_id)
            resp = create_evidence_from_osint(
                thread_db,
                actor,
                investigation_id=inv_id,
                osint_result_id=osint_result_id,
            )
            return resp.id

    with ThreadPoolExecutor(max_workers=5) as pool:
        created_ids = list(pool.map(worker, result_ids))

    assert len(created_ids) == 5

    with SessionFactory() as verify_db:
        actor = verify_db.get(User, user_id)
        verification = verify_investigation_evidence(verify_db, actor, inv_id)
        assert verification.verification_status == IntegrityStatus.INTACT
        assert verification.total_records_checked == 5

    Base.metadata.drop_all(bind=conc_engine)
    conc_engine.dispose()


def _multiprocess_worker(args: tuple[str, int, int, int]) -> int:
    db_url, user_id, inv_id, osint_result_id = args
    proc_engine = build_engine(db_url)
    ProcSession = sessionmaker(autocommit=False, autoflush=False, bind=proc_engine)
    try:
        with ProcSession() as proc_db:
            actor = proc_db.get(User, user_id)
            resp = create_evidence_from_osint(
                proc_db,
                actor,
                investigation_id=inv_id,
                osint_result_id=osint_result_id,
            )
            return resp.id
    finally:
        proc_engine.dispose()


def test_multiprocess_evidence_creation_serializes_cleanly(tmp_path) -> None:
    db_file = tmp_path / "multiprocess_evidence.db"
    db_url = f"sqlite:///{db_file}"
    mp_engine = build_engine(db_url)
    Base.metadata.create_all(bind=mp_engine)
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=mp_engine)

    with SessionFactory() as setup_db:
        user = User(
            full_name="MP User",
            email="mp@example.com",
            password_hash=hash_password("Password123"),
            role=UserRole.INVESTIGATOR.value,
            is_active=True,
        )
        setup_db.add(user)
        setup_db.flush()

        from app.models.investigation import Investigation

        inv = Investigation(
            case_title="Multi-Process Lock Test",
            case_description="Verifying BEGIN IMMEDIATE serialization across OS processes.",
            case_reference="CASE-MP-01",
            investigation_purpose="Authorized cross-process database lock verification",
            status="ACTIVE",
            created_by=user.id,
        )
        setup_db.add(inv)
        setup_db.flush()

        results = _seed_osint_results(
            setup_db, investigation_id=inv.id, user_id=user.id, count=4
        )
        user_id = user.id
        inv_id = inv.id
        tasks = [(db_url, user_id, inv_id, r.id) for r in results]

    with ProcessPoolExecutor(max_workers=4) as pool:
        created_ids = list(pool.map(_multiprocess_worker, tasks))

    assert len(set(created_ids)) == 4

    with SessionFactory() as verify_db:
        actor = verify_db.get(User, user_id)
        verification = verify_investigation_evidence(verify_db, actor, inv_id)
        assert verification.verification_status == IntegrityStatus.INTACT
        assert verification.total_records_checked == 4

    mp_engine.dispose()


def test_evidence_filters_chain_hash_tamper_trailing_delete_and_special_char_exports(
    client, db_session
) -> None:
    # Unauthenticated access returns 401
    assert client.get("/api/investigations/1/evidence").status_code == 401
    assert client.post("/api/investigations/1/evidence/verify").status_code == 401

    owner, owner_token = _register_and_login(
        client, "QA Owner", "qa_owner@example.com", "Password123"
    )
    editor, editor_token = _register_and_login(
        client, "QA Editor", "qa_editor@example.com", "Password123"
    )
    owner_headers = {"Authorization": f"Bearer {owner_token}"}
    editor_headers = {"Authorization": f"Bearer {editor_token}"}

    # Invalid investigation ID returns 404
    assert client.get("/api/investigations/999999/evidence", headers=owner_headers).status_code == 404

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "QA & Security <Ledger>",
            "case_description": "Testing filters, trailing delete, editor access, and special chars.",
            "case_reference": "CASE-QA-600",
            "investigation_purpose": "Authorized regression test for evidence exports and RBAC",
        },
        headers=owner_headers,
    ).json()["id"]

    # Grant EDITOR permission to second investigator
    client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": editor["id"], "permission": "EDITOR"},
        headers=owner_headers,
    )

    # Seed an OSINT result with XML/CSV special characters and an accidental secret key
    lookup = OsintLookup(
        investigation_id=case_id,
        identifier_type=IdentifierType.URL.value,
        original_value="https://example.com/search?a=1&b=2&tag=<test>,val",
        normalized_value="https://example.com/search?a=1&b=2&tag=<test>,val",
        requested_sources=["urlhaus"],
        saved_to_investigation=True,
        initiated_by=editor["id"],
    )
    db_session.add(lookup)
    db_session.flush()

    special_res = OsintLookupResult(
        lookup_id=lookup.id,
        investigation_id=case_id,
        source_name="urlhaus",
        indicator='https://example.com/search?a=1&b=2&tag=<test>,"quoted"',
        lookup_status=OsintLookupStatus.SUCCESS.value,
        collected_at_utc=datetime(2026, 12, 18, 2, 0, 0, tzinfo=timezone.utc),
        source_reference="https://urlhaus.abuse.ch/api/?q=1&k=2",
        normalized_data={
            "note": 'comma, separated & <xml> "value"',
            "api_key": "SHOULD_NOT_EXPORT",
            "nested": {"authorization": "Bearer SECRET"},
        },
    )
    db_session.add(special_res)
    db_session.commit()
    db_session.refresh(special_res)

    # EDITOR can add evidence
    ev_resp = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": special_res.id},
        headers=editor_headers,
    )
    assert ev_resp.status_code == 201, ev_resp.text
    ev_id = ev_resp.json()["id"]

    # Non-existent evidence ID returns 404
    assert (
        client.get(
            f"/api/investigations/{case_id}/evidence/999999",
            headers=owner_headers,
        ).status_code
        == 404
    )

    # Search and filter query parameters work
    filtered = client.get(
        f"/api/investigations/{case_id}/evidence?source_name=urlhaus&evidence_type=URL&search=quoted",
        headers=owner_headers,
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1

    miss = client.get(
        f"/api/investigations/{case_id}/evidence?source_name=dns",
        headers=owner_headers,
    )
    assert miss.status_code == 200
    assert miss.json()["total"] == 0

    # JSON, CSV, and PDF exports handle XML/CSV special characters & strip sensitive keys
    json_exp = client.get(
        f"/api/investigations/{case_id}/evidence/export?format=json",
        headers=owner_headers,
    )
    assert json_exp.status_code == 200
    assert "SHOULD_NOT_EXPORT" not in json_exp.text
    assert "Bearer SECRET" not in json_exp.text

    csv_exp = client.get(
        f"/api/investigations/{case_id}/evidence/export?format=csv",
        headers=owner_headers,
    )
    assert csv_exp.status_code == 200
    csv_rows = list(csv.reader(io.StringIO(csv_exp.content.decode("utf-8"))))
    assert len(csv_rows) == 2
    assert 'https://example.com/search?a=1&b=2&tag=<test>,"quoted"' in csv_rows[1][3]
    assert "SHOULD_NOT_EXPORT" not in csv_exp.text

    pdf_exp = client.get(
        f"/api/investigations/{case_id}/evidence/export?format=pdf",
        headers=owner_headers,
    )
    assert pdf_exp.status_code == 200
    assert pdf_exp.content.startswith(b"%PDF-")

    # Alter chain_hash directly -> CHAIN_BROKEN
    rec = db_session.get(EvidenceRecord, ev_id)
    orig_chain = rec.chain_hash
    rec.chain_hash = "a" * 64
    db_session.commit()

    bad_chain = client.post(
        f"/api/investigations/{case_id}/evidence/verify",
        headers=owner_headers,
    )
    assert bad_chain.status_code == 200
    assert bad_chain.json()["verification_status"] == IntegrityStatus.CHAIN_BROKEN.value
    assert bad_chain.json()["first_failed_evidence_id"] == ev_id

    # Restore chain_hash, then delete the trailing (only) record -> CHAIN_BROKEN via audit count
    rec.chain_hash = orig_chain
    db_session.commit()
    db_session.delete(rec)
    db_session.commit()

    missing_tail = client.post(
        f"/api/investigations/{case_id}/evidence/verify",
        headers=owner_headers,
    )
    assert missing_tail.status_code == 200
    assert missing_tail.json()["verification_status"] == IntegrityStatus.CHAIN_BROKEN.value
