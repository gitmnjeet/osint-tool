from datetime import datetime, timezone
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from app.core.security import hash_password
from app.db.base import Base
from app.models.enums import InvestigationStatus, UserRole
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


def _create_admin(db_session, email: str = "dash_admin@example.com") -> User:
    admin = User(
        full_name="Dashboard Admin",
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
    indicator: str,
    ip: str,
) -> EvidenceRecord:
    ts = datetime.now(timezone.utc)
    normalized_payload = {
        "lookup_status": "SUCCESS",
        "indicator": indicator,
        "data": {"records": {"A": [ip]}},
    }
    ch = compute_content_hash(
        investigation_id=investigation_id,
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference=f"dns://{indicator}",
        original_indicator=indicator,
        normalized_data=normalized_payload,
        collected_at_utc=ts,
        created_by=created_by,
    )
    from sqlalchemy import select

    last = db_session.scalar(
        select(EvidenceRecord)
        .where(EvidenceRecord.investigation_id == investigation_id)
        .order_by(EvidenceRecord.id.desc())
        .limit(1)
    )
    prev_hash = last.chain_hash if last else GENESIS_CHAIN_HASH
    rec = EvidenceRecord(
        investigation_id=investigation_id,
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference=f"dns://{indicator}",
        original_indicator=indicator,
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


def test_dashboard_requires_auth_and_empty_database(client, db_session) -> None:
    unauth = client.get("/api/dashboard/overview")
    assert unauth.status_code == 401

    _, token = _register_and_login(
        client, "Empty Case User", "empty_dash@example.com", "Password1234"
    )
    res = client.get(
        "/api/dashboard/overview",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200, res.text
    data = res.json()

    assert data["user_role"] == "INVESTIGATOR"
    assert data["summary"] == {
        "total_investigations": 0,
        "active_investigations": 0,
        "in_review_investigations": 0,
        "completed_investigations": 0,
        "archived_investigations": 0,
        "total_evidence_records": 0,
        "total_identifiers_analyzed": 0,
        "total_correlations": 0,
        "total_reports": 0,
    }
    assert len(data["activity_series"]) == 7
    assert all(
        pt["investigations_opened"] == 0
        and pt["evidence_added"] == 0
        and pt["correlations_found"] == 0
        for pt in data["activity_series"]
    )
    assert data["recent_investigations"] == []
    assert data["recent_activity"] == []


def test_dashboard_kpis_roles_and_case_isolation(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    inv_a, inv_a_token = _register_and_login(
        client, "Investigator Alpha", "inv_a@example.com", "Password1234"
    )
    inv_b, inv_b_token = _register_and_login(
        client, "Investigator Beta", "inv_b@example.com", "Password1234"
    )
    viewer, viewer_token = _register_and_login(
        client, "Scoped Viewer", "viewer_dash@example.com", "Password1234"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers=admin_headers,
    )

    headers_a = {"Authorization": f"Bearer {inv_a_token}"}
    headers_b = {"Authorization": f"Bearer {inv_b_token}"}
    headers_v = {"Authorization": f"Bearer {viewer_token}"}

    # Investigator A creates 2 investigations (1 ACTIVE, 1 COMPLETED)
    case_a1 = client.post(
        "/api/investigations",
        json={
            "case_title": "Alpha Active Case",
            "case_description": "Scoped test case A1",
            "case_reference": "DASH-A-01",
            "investigation_purpose": "Authorized dashboard KPI check",
            "status": "ACTIVE",
        },
        headers=headers_a,
    ).json()["id"]

    case_a2 = client.post(
        "/api/investigations",
        json={
            "case_title": "Alpha Completed Case",
            "case_description": "Scoped test case A2",
            "case_reference": "DASH-A-02",
            "investigation_purpose": "Authorized dashboard KPI check",
            "status": "COMPLETED",
        },
        headers=headers_a,
    ).json()["id"]

    # Investigator B creates 1 isolated investigation
    case_b1 = client.post(
        "/api/investigations",
        json={
            "case_title": "Beta Isolated Case",
            "case_description": "Isolated case B1",
            "case_reference": "DASH-B-01",
            "investigation_purpose": "Isolation check",
            "status": "ACTIVE",
        },
        headers=headers_b,
    ).json()["id"]

    # Assign Viewer ONLY to Case A1
    add_mem = client.post(
        f"/api/investigations/{case_a1}/members",
        json={"user_id": viewer["id"], "permission": "VIEWER"},
        headers=headers_a,
    )
    assert add_mem.status_code in (200, 201), add_mem.text

    # Add 2 validated identifiers to Case A1 and 1 to Case B1
    for dom in ("alpha-one.example", "alpha-two.example"):
        val_res = client.post(
            "/api/identifiers/validate",
            json={
                "value": dom,
                "identifier_type": "DOMAIN",
                "investigation_id": case_a1,
                "save_to_investigation": True,
            },
            headers=headers_a,
        )
        assert val_res.status_code == 200, val_res.text

    val_b = client.post(
        "/api/identifiers/validate",
        json={
            "value": "beta-secret.example",
            "identifier_type": "DOMAIN",
            "investigation_id": case_b1,
            "save_to_investigation": True,
        },
        headers=headers_b,
    )
    assert val_b.status_code == 200, val_b.text

    # Add 2 correlating evidence records to Case A1 and 1 to Case B1
    _add_evidence(
        db_session,
        investigation_id=case_a1,
        created_by=inv_a["id"],
        indicator="alpha-one.example",
        ip="198.51.100.42",
    )
    _add_evidence(
        db_session,
        investigation_id=case_a1,
        created_by=inv_a["id"],
        indicator="alpha-two.example",
        ip="198.51.100.42",
    )
    _add_evidence(
        db_session,
        investigation_id=case_b1,
        created_by=inv_b["id"],
        indicator="beta-secret.example",
        ip="198.51.100.99",
    )

    corr_run = client.post(
        f"/api/investigations/{case_a1}/correlations/run",
        headers=headers_a,
    )
    assert corr_run.status_code in (200, 201), corr_run.text

    rep_res = client.post(
        f"/api/investigations/{case_a1}/reports",
        json={"title": "Alpha Report", "status": "DRAFT", "analyst_notes": "Checked"},
        headers=headers_a,
    )
    assert rep_res.status_code in (200, 201), rep_res.text

    # Investigator A sees Case A1 + A2 only (isolated from Case B1)
    dash_a = client.get("/api/dashboard/overview", headers=headers_a).json()
    assert dash_a["summary"] == {
        "total_investigations": 2,
        "active_investigations": 1,
        "in_review_investigations": 0,
        "completed_investigations": 1,
        "archived_investigations": 0,
        "total_evidence_records": 2,
        "total_identifiers_analyzed": 2,
        "total_correlations": 1,
        "total_reports": 1,
    }
    refs_a = [c["case_reference"] for c in dash_a["recent_investigations"]]
    assert set(refs_a) == {"DASH-A-01", "DASH-A-02"}
    assert "DASH-B-01" not in refs_a
    assert all(act["case_reference"] != "DASH-B-01" for act in dash_a["recent_activity"])
    case_a1_row = next(c for c in dash_a["recent_investigations"] if c["id"] == case_a1)
    assert case_a1_row["evidence_count"] == 2
    assert case_a1_row["identifier_count"] == 2
    assert case_a1_row["correlation_count"] == 1

    # Viewer sees ONLY Case A1 (not Case A2, not Case B1)
    dash_v = client.get("/api/dashboard/overview", headers=headers_v).json()
    assert dash_v["user_role"] == "VIEWER"
    assert dash_v["summary"] == {
        "total_investigations": 1,
        "active_investigations": 1,
        "in_review_investigations": 0,
        "completed_investigations": 0,
        "archived_investigations": 0,
        "total_evidence_records": 2,
        "total_identifiers_analyzed": 2,
        "total_correlations": 1,
        "total_reports": 1,
    }
    assert [c["case_reference"] for c in dash_v["recent_investigations"]] == ["DASH-A-01"]

    # Admin sees ALL 3 cases across Investigator A and B
    dash_admin = client.get("/api/dashboard/overview", headers=admin_headers).json()
    assert dash_admin["user_role"] == "ADMIN"
    assert dash_admin["summary"] == {
        "total_investigations": 3,
        "active_investigations": 2,
        "in_review_investigations": 0,
        "completed_investigations": 1,
        "archived_investigations": 0,
        "total_evidence_records": 3,
        "total_identifiers_analyzed": 3,
        "total_correlations": 1,
        "total_reports": 1,
    }
    assert sum(pt["investigations_opened"] for pt in dash_admin["activity_series"]) == 3
    assert sum(pt["evidence_added"] for pt in dash_admin["activity_series"]) == 3
    assert sum(pt["correlations_found"] for pt in dash_admin["activity_series"]) == 1


def test_alembic_fresh_upgrade_downgrade_and_existing_db_stamp(tmp_path: Path) -> None:
    backend_dir = Path(__file__).resolve().parents[1]
    alembic_ini = backend_dir / "alembic.ini"

    # 1. Fresh SQLite database: upgrade head -> verify 17 ORM tables + zero diff -> downgrade base -> upgrade head
    fresh_db = tmp_path / "fresh_alembic.db"
    fresh_url = f"sqlite:///{fresh_db.as_posix()}"
    cfg = Config(str(alembic_ini))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", fresh_url)

    command.upgrade(cfg, "head")

    engine = create_engine(fresh_url, future=True)
    try:
        tables = set(inspect(engine).get_table_names())
        expected_tables = set(Base.metadata.tables.keys())
        assert expected_tables.issubset(tables)
        assert "alembic_version" in tables

        with engine.connect() as conn:
            mig_ctx = MigrationContext.configure(conn)
            diffs = compare_metadata(mig_ctx, Base.metadata)
            assert diffs == [], f"Unexpected schema diff after upgrade: {diffs}"
    finally:
        engine.dispose()

    command.downgrade(cfg, "base")
    engine_after_down = create_engine(fresh_url, future=True)
    try:
        tables_after_down = set(inspect(engine_after_down).get_table_names())
        assert set(Base.metadata.tables.keys()).isdisjoint(tables_after_down)
    finally:
        engine_after_down.dispose()

    command.upgrade(cfg, "head")

    # 2. Pre-existing SQLite DB (created before Alembic via create_all with existing user record):
    #    stamp head preserves rows and matches Base.metadata with zero diffs.
    existing_db = tmp_path / "existing_pre_alembic.db"
    existing_url = f"sqlite:///{existing_db.as_posix()}"
    pre_engine = create_engine(existing_url, future=True)
    try:
        Base.metadata.create_all(bind=pre_engine)
        with pre_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (full_name, email, password_hash, role, is_active, created_at, updated_at) "
                    "VALUES ('Existing User', 'legacy@example.com', 'hash', 'INVESTIGATOR', 1, '2026-12-19 00:00:00', '2026-12-19 00:00:00')"
                )
            )
    finally:
        pre_engine.dispose()

    cfg_existing = Config(str(alembic_ini))
    cfg_existing.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg_existing.set_main_option("sqlalchemy.url", existing_url)
    command.stamp(cfg_existing, "head")

    verify_engine = create_engine(existing_url, future=True)
    try:
        with verify_engine.connect() as conn:
            row = conn.execute(
                text("SELECT email FROM users WHERE email = 'legacy@example.com'")
            ).fetchone()
            assert row is not None and row[0] == "legacy@example.com"
            mig_ctx = MigrationContext.configure(conn)
            diffs = compare_metadata(mig_ctx, Base.metadata)
            assert diffs == [], f"Unexpected schema diff on stamped existing DB: {diffs}"
    finally:
        verify_engine.dispose()
