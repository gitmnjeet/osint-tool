import hashlib
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import httpx
from sqlalchemy import create_engine, select

from app.config import Settings, get_settings
from app.core.security import hash_password
from app.models.audit_log import AuditLog
from app.models.enums import (
    CheckpointComparisonStatus,
    IdentifierType,
    OsintLookupStatus,
    UserRole,
)
from app.models.evidence import EvidenceCheckpoint, EvidenceRecord
from app.models.osint_lookup import OsintLookup, OsintLookupResult, OsintRawResponse
from app.models.user import User
from app.services.evidence_hash import GENESIS_CHAIN_HASH, compute_checkpoint_hash
from app.services.osint.abuseipdb_connector import AbuseIpDbConnector
from app.services.osint.rdap_connector import RdapConnector
from app.services.osint.shodan_connector import ShodanInternetDbConnector
from app.services.osint.virustotal_connector import VirusTotalConnector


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


def _create_admin(db_session, email: str = "phase_c_admin@example.com") -> User:
    admin = User(
        full_name="Phase C Admin",
        email=email,
        password_hash=hash_password("AdminPass12345"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def test_raw_response_preservation_redaction_truncation_and_duplicates(
    client, db_session, monkeypatch
) -> None:
    _, owner_token = _register_and_login(
        client, "Raw Owner", "raw_owner@example.com", "Password1234"
    )
    _, outsider_token = _register_and_login(
        client, "Raw Outsider", "raw_outsider@example.com", "Password1234"
    )
    owner_headers = {"Authorization": f"Bearer {owner_token}"}
    outsider_headers = {"Authorization": f"Bearer {outsider_token}"}

    # 1. Direct connector unit verification: JSON, TEXT, truncation, and secret redaction
    secret_settings = Settings(
        virustotal_api_key="vt-super-secret-token-999",
        osint_raw_response_max_bytes=1024,
    )

    def json_with_secrets_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={
                "data": {
                    "attributes": {
                        "reputation": 5,
                        "last_analysis_stats": {"malicious": 0, "harmless": 10},
                    }
                },
                "debug_leak": "Authorization: Bearer vt-super-secret-token-999",
                "api_key": "should-be-redacted",
            },
        )

    vt_client = httpx.Client(transport=httpx.MockTransport(json_with_secrets_handler))
    vt_out = VirusTotalConnector().lookup(
        "example.com", IdentifierType.DOMAIN, secret_settings, client=vt_client
    )
    assert vt_out.lookup_status == OsintLookupStatus.SUCCESS
    assert vt_out.raw_response is not None
    assert vt_out.raw_response.response_format == "JSON"
    assert "vt-super-secret-token-999" not in vt_out.raw_response.raw_body
    assert "should-be-redacted" not in vt_out.raw_response.raw_body
    assert "[REDACTED]" in vt_out.raw_response.raw_body
    assert (
        vt_out.raw_response.response_sha256
        == hashlib.sha256(vt_out.raw_response.raw_body.encode("utf-8")).hexdigest()
    )

    # Non-JSON text response + size truncation test
    huge_text = "<html>Upstream gateway timeout " + ("A" * 2048) + "</html>"

    def text_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=huge_text,
        )

    rdap_text_client = httpx.Client(transport=httpx.MockTransport(text_handler))
    rdap_out = RdapConnector().lookup(
        "textfail.example", IdentifierType.DOMAIN, secret_settings, client=rdap_text_client
    )
    assert rdap_out.lookup_status == OsintLookupStatus.INVALID_RESPONSE
    assert rdap_out.raw_response is not None
    assert rdap_out.raw_response.response_format == "TEXT"
    assert rdap_out.raw_response.is_truncated is True
    assert rdap_out.raw_response.stored_byte_size <= 1024
    assert rdap_out.raw_response.original_byte_size > 1024
    assert (
        rdap_out.raw_response.response_sha256
        == hashlib.sha256(rdap_out.raw_response.raw_body.encode("utf-8")).hexdigest()
    )

    # 2. API end-to-end raw preservation + duplicate lookup preservation + RBAC
    case = client.post(
        "/api/investigations",
        json={
            "case_title": "Raw OSINT Case",
            "case_description": "Verify raw OSINT preservation across duplicate runs.",
            "case_reference": "CASE-RAW-01",
            "investigation_purpose": "Authorized raw telemetry preservation verification",
        },
        headers=owner_headers,
    ).json()
    case_id = case["id"]

    from app.services.osint.connector_registry import get_connector

    shodan = get_connector("shodan_internetdb")
    call_counter = {"n": 0}

    def fake_shodan(indicator, identifier_type, settings, client=None):
        call_counter["n"] += 1
        fake_resp = httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"ip": indicator, "ports": [80 + call_counter["n"]], "token": "hidden-token"},
        )
        return shodan._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=f"https://internetdb.shodan.io/{indicator}",
            normalized_data={"ip": indicator, "ports": [80 + call_counter["n"]]},
            http_response=fake_resp,
            settings=settings,
            request_metadata={"method": "GET"},
        )

    monkeypatch.setattr(shodan, "lookup", fake_shodan)

    r1 = client.post(
        "/api/osint/lookup",
        json={
            "value": "8.8.8.8",
            "sources": ["shodan_internetdb"],
            "investigation_id": case_id,
            "save_to_investigation": True,
        },
        headers=owner_headers,
    )
    assert r1.status_code == 200, r1.text
    res1 = r1.json()["results"][0]
    assert res1["has_raw_response"] is True
    assert res1["response_format"] == "JSON"

    # Second lookup with force_refresh=True preserves a separate historical observation
    r2 = client.post(
        "/api/osint/lookup",
        json={
            "value": "8.8.8.8",
            "sources": ["shodan_internetdb"],
            "investigation_id": case_id,
            "save_to_investigation": True,
            "force_refresh": True,
        },
        headers=owner_headers,
    )
    assert r2.status_code == 200, r2.text
    res2 = r2.json()["results"][0]
    assert res2["id"] != res1["id"]
    assert res2["raw_response_sha256"] != res1["raw_response_sha256"]

    raw_rows = list(db_session.scalars(select(OsintRawResponse)).all())
    assert len(raw_rows) == 2

    # Save first result to evidence ledger and retrieve via both OSINT & Evidence raw endpoints
    ev_resp = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": res1["id"]},
        headers=owner_headers,
    )
    assert ev_resp.status_code == 201, ev_resp.text
    ev_data = ev_resp.json()
    assert ev_data["has_raw_response"] is True
    assert ev_data["raw_response_sha256"] == res1["raw_response_sha256"]

    raw_ev = client.get(
        f"/api/investigations/{case_id}/evidence/{ev_data['id']}/raw-response",
        headers=owner_headers,
    )
    assert raw_ev.status_code == 200
    assert "hidden-token" not in raw_ev.json()["raw_body"]
    assert "[REDACTED]" in raw_ev.json()["raw_body"]

    # Outsider cannot retrieve raw OSINT or Evidence raw responses
    assert (
        client.get(
            f"/api/osint/results/{res1['id']}/raw-response", headers=outsider_headers
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/investigations/{case_id}/evidence/{ev_data['id']}/raw-response",
            headers=outsider_headers,
        ).status_code
        == 403
    )


def test_failed_osint_lookups_all_statuses_ledger_and_no_correlation_boost(
    client, db_session, monkeypatch
) -> None:
    _, owner_token = _register_and_login(
        client, "Fail Owner", "fail_owner@example.com", "Password1234"
    )
    headers = {"Authorization": f"Bearer {owner_token}"}

    # Verify all status classifications directly on connectors
    def timeout_handler(_req: httpx.Request):
        raise httpx.ReadTimeout("simulated timeout")

    def rate_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="Too Many Requests")

    def invalid_json_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>bad json</html>")

    def error_500_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "server error"})

    def not_found_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"detail": "not found"})

    settings = Settings(abuseipdb_api_key="")
    assert (
        RdapConnector()
        .lookup(
            "8.8.8.8",
            IdentifierType.IP_ADDRESS,
            settings,
            client=httpx.Client(transport=httpx.MockTransport(timeout_handler)),
        )
        .lookup_status
        == OsintLookupStatus.TIMEOUT
    )
    assert (
        RdapConnector()
        .lookup(
            "8.8.8.8",
            IdentifierType.IP_ADDRESS,
            settings,
            client=httpx.Client(transport=httpx.MockTransport(invalid_json_handler)),
        )
        .lookup_status
        == OsintLookupStatus.INVALID_RESPONSE
    )
    assert (
        ShodanInternetDbConnector()
        .lookup(
            "8.8.8.8",
            IdentifierType.IP_ADDRESS,
            settings,
            client=httpx.Client(transport=httpx.MockTransport(rate_handler)),
        )
        .lookup_status
        == OsintLookupStatus.RATE_LIMITED
    )
    assert (
        ShodanInternetDbConnector()
        .lookup(
            "8.8.8.8",
            IdentifierType.IP_ADDRESS,
            settings,
            client=httpx.Client(transport=httpx.MockTransport(error_500_handler)),
        )
        .lookup_status
        == OsintLookupStatus.ERROR
    )
    assert (
        ShodanInternetDbConnector()
        .lookup(
            "8.8.8.8",
            IdentifierType.IP_ADDRESS,
            settings,
            client=httpx.Client(transport=httpx.MockTransport(not_found_handler)),
        )
        .lookup_status
        == OsintLookupStatus.NO_MATCH
    )
    assert (
        AbuseIpDbConnector()
        .lookup("8.8.8.8", IdentifierType.IP_ADDRESS, settings)
        .lookup_status
        == OsintLookupStatus.UNAVAILABLE
    )

    # Create investigation and run lookup with failed statuses + save_to_investigation=True
    case = client.post(
        "/api/investigations",
        json={
            "case_title": "Failed Telemetry Case",
            "case_description": "Verify failed lookup records in Evidence Ledger.",
            "case_reference": "CASE-FAIL-01",
            "investigation_purpose": "Verify failed OSINT attempts do not inflate confidence",
        },
        headers=headers,
    ).json()
    case_id = case["id"]

    from app.services.osint.connector_registry import get_connector

    rdap = get_connector("rdap")
    shodan = get_connector("shodan_internetdb")
    threatfox = get_connector("threatfox")
    abuseipdb = get_connector("abuseipdb")
    urlhaus = get_connector("urlhaus")

    monkeypatch.setattr(
        rdap,
        "lookup",
        lambda indicator, identifier_type, settings, client=None: rdap._build_output(
            indicator=indicator,
            status=OsintLookupStatus.TIMEOUT,
            source_reference=f"https://rdap.org/ip/{indicator}",
            error_message="RDAP lookup timed out.",
            settings=settings,
        ),
    )
    monkeypatch.setattr(
        shodan,
        "lookup",
        lambda indicator, identifier_type, settings, client=None: shodan._build_output(
            indicator=indicator,
            status=OsintLookupStatus.INVALID_RESPONSE,
            source_reference=f"https://internetdb.shodan.io/{indicator}",
            error_message="Shodan InternetDB returned invalid JSON.",
            raw_payload="<html>502 Bad Gateway</html>",
            raw_format="TEXT",
            settings=settings,
        ),
    )
    monkeypatch.setattr(
        threatfox,
        "lookup",
        lambda indicator, identifier_type, settings, client=None: threatfox._build_output(
            indicator=indicator,
            status=OsintLookupStatus.RATE_LIMITED,
            source_reference="https://threatfox-api.abuse.ch/api/v1/",
            error_message="Rate limit exceeded.",
            settings=settings,
        ),
    )
    monkeypatch.setattr(
        abuseipdb,
        "lookup",
        lambda indicator, identifier_type, settings, client=None: abuseipdb._build_output(
            indicator=indicator,
            status=OsintLookupStatus.UNAVAILABLE,
            source_reference="https://api.abuseipdb.com/api/v2/check",
            error_message="API key unconfigured.",
            settings=settings,
        ),
    )
    monkeypatch.setattr(
        urlhaus,
        "lookup",
        lambda indicator, identifier_type, settings, client=None: urlhaus._build_output(
            indicator=indicator,
            status=OsintLookupStatus.ERROR,
            source_reference="https://urlhaus-api.abuse.ch/v1/host/",
            error_message="URLhaus HTTP 503.",
            settings=settings,
        ),
    )

    lk = client.post(
        "/api/osint/lookup",
        json={
            "value": "8.8.8.8",
            "sources": ["rdap", "shodan_internetdb", "threatfox", "abuseipdb", "urlhaus"],
            "investigation_id": case_id,
            "save_to_investigation": True,
        },
        headers=headers,
    )
    assert lk.status_code == 200, lk.text

    # All 5 failed lookup attempts are preserved in Evidence Ledger as FAILED_LOOKUP
    ev_list = client.get(
        f"/api/investigations/{case_id}/evidence?lookup_status=FAILED_ONLY",
        headers=headers,
    )
    assert ev_list.status_code == 200
    ev_body = ev_list.json()
    assert ev_body["total"] == 5
    assert {item["lookup_status"] for item in ev_body["items"]} == {
        "TIMEOUT",
        "INVALID_RESPONSE",
        "RATE_LIMITED",
        "UNAVAILABLE",
        "ERROR",
    }
    assert all(item["record_category"] == "FAILED_LOOKUP" for item in ev_body["items"])

    # Lookup attempts history endpoint returns historical attempts and status filtering
    att = client.get(
        f"/api/investigations/{case_id}/evidence/lookup-attempts?lookup_status=TIMEOUT",
        headers=headers,
    )
    assert att.status_code == 200
    assert att.json()["total"] == 1
    assert att.json()["items"][0]["source_name"] == "rdap"

    # Running correlation must NOT use failed lookups to create correlations or raise confidence
    corr_run = client.post(
        f"/api/investigations/{case_id}/correlations/run",
        headers=headers,
    )
    assert corr_run.status_code == 400
    assert corr_run.json()["error"]["code"] == "INSUFFICIENT_EVIDENCE"

    # Integrity verification over chain containing failed lookup telemetry remains INTACT
    verif = client.post(
        f"/api/investigations/{case_id}/evidence/verify",
        headers=headers,
    )
    assert verif.status_code == 200
    assert verif.json()["verification_status"] == "INTACT"


def test_graphml_export_checkpoints_and_report_integrity_section(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    _, owner_token = _register_and_login(
        client, "Checkpoint Owner", "cp_owner@example.com", "Password1234"
    )
    viewer, viewer_token = _register_and_login(
        client, "Checkpoint Viewer", "cp_viewer@example.com", "Password1234"
    )
    _, outsider_token = _register_and_login(
        client, "Checkpoint Outsider", "cp_outsider@example.com", "Password1234"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers=admin_headers,
    )

    owner_headers = {"Authorization": f"Bearer {owner_token}"}
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
    outsider_headers = {"Authorization": f"Bearer {outsider_token}"}

    case = client.post(
        "/api/investigations",
        json={
            "case_title": "GraphML & Checkpoint Case <script>&\"test\"",
            "case_description": "Testing XML escaping, checkpoints, and report chain hash.",
            "case_reference": "CASE-PHASE-C1",
            "investigation_purpose": "Authorized Phase C integrity verification",
        },
        headers=owner_headers,
    ).json()
    case_id = case["id"]

    client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": viewer["id"], "permission": "VIEWER"},
        headers=owner_headers,
    )

    # Seed 2 evidence records (one with special XML characters in indicator/notes)
    lk = OsintLookup(
        investigation_id=case_id,
        identifier_type=IdentifierType.DOMAIN.value,
        original_value="alpha.example",
        normalized_value="alpha.example",
        requested_sources=["dns"],
        saved_to_investigation=True,
        initiated_by=admin.id,
    )
    db_session.add(lk)
    db_session.flush()

    r1 = OsintLookupResult(
        lookup_id=lk.id,
        investigation_id=case_id,
        source_name="dns",
        indicator="alpha&one.example",
        lookup_status=OsintLookupStatus.SUCCESS.value,
        collected_at_utc=datetime(2026, 12, 19, 1, 0, 0, tzinfo=timezone.utc),
        source_reference="dns://alpha&one.example?a=1&b=<tag>",
        normalized_data={"records": {"A": ["198.51.100.42"], "NS": ["ns1.alpha.test"]}},
    )
    r2 = OsintLookupResult(
        lookup_id=lk.id,
        investigation_id=case_id,
        source_name="dns",
        indicator="beta.example",
        lookup_status=OsintLookupStatus.SUCCESS.value,
        collected_at_utc=datetime(2026, 12, 19, 1, 5, 0, tzinfo=timezone.utc),
        source_reference="dns://beta.example",
        normalized_data={"records": {"A": ["198.51.100.42"], "NS": ["ns1.alpha.test"]}},
    )
    r_fail = OsintLookupResult(
        lookup_id=lk.id,
        investigation_id=case_id,
        source_name="threatfox",
        indicator="beta.example",
        lookup_status=OsintLookupStatus.TIMEOUT.value,
        collected_at_utc=datetime(2026, 12, 19, 1, 6, 0, tzinfo=timezone.utc),
        source_reference="https://threatfox-api.abuse.ch/api/v1/",
        normalized_data={},
        error_message="Timed out",
    )
    db_session.add_all([r1, r2, r_fail])
    db_session.commit()

    ev1 = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": r1.id},
        headers=owner_headers,
    ).json()
    ev2 = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": r2.id},
        headers=owner_headers,
    ).json()
    ev_fail = client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": r_fail.id, "allow_failed_lookup": True},
        headers=owner_headers,
    ).json()
    assert ev_fail["record_category"] == "FAILED_LOOKUP"
    final_chain_hash = ev_fail["chain_hash"]

    # Run correlation and reject one relationship, confirm the other
    corr_run = client.post(
        f"/api/investigations/{case_id}/correlations/run", headers=owner_headers
    )
    assert corr_run.status_code == 200
    corrs = client.get(
        f"/api/investigations/{case_id}/correlations", headers=owner_headers
    ).json()["items"]
    assert len(corrs) >= 2

    client.patch(
        f"/api/investigations/{case_id}/correlations/{corrs[0]['id']}/review",
        json={
            "review_status": "DISMISSED_FALSE_LINK",
            "review_notes": "Shared test IP <infra> & CDN overlap dismissed intentionally.",
        },
        headers=owner_headers,
    )
    client.patch(
        f"/api/investigations/{case_id}/correlations/{corrs[1]['id']}/review",
        json={
            "review_status": "CONFIRMED",
            "review_notes": "Confirmed matching NS infrastructure across records.",
        },
        headers=owner_headers,
    )

    # 1. GraphML export + XML parsing + escaping + rejected edge preservation + RBAC
    assert (
        client.get(
            f"/api/investigations/{case_id}/graph/export/graphml",
            headers=outsider_headers,
        ).status_code
        == 403
    )
    gml_viewer = client.get(
        f"/api/investigations/{case_id}/graph/export/graphml",
        headers=viewer_headers,
    )
    assert gml_viewer.status_code == 200
    assert "application/graphml+xml" in gml_viewer.headers["content-type"]

    root = ET.fromstring(gml_viewer.content)
    ns = {"g": "http://graphml.graphdrawing.org/xmlns"}
    nodes = root.findall(".//g:node", ns)
    edges = root.findall(".//g:edge", ns)
    assert len(nodes) == 2
    assert len(edges) == len(corrs)
    edge_data_values = [
        [d.text for d in edge.findall("g:data", ns)] for edge in edges
    ]
    flat_values = [val for vals in edge_data_values for val in vals if val]
    assert "DISMISSED_FALSE_LINK" in flat_values
    assert "VERIFIED" in flat_values
    assert "true" in flat_values  # is_rejected=true for preserved rejected link

    # 2. Integrity Checkpoints: create, export, acknowledge, import-verify (MATCHES / CANNOT_VERIFY / DIFFERS)
    assert (
        client.post(
            f"/api/investigations/{case_id}/evidence/checkpoints",
            json={},
            headers=viewer_headers,
        ).status_code
        == 403
    )
    cp_resp = client.post(
        f"/api/investigations/{case_id}/evidence/checkpoints",
        json={"external_reference": "worm-archive://slot-42", "notes": "Pre-report snapshot"},
        headers=owner_headers,
    )
    assert cp_resp.status_code == 201, cp_resp.text
    cp = cp_resp.json()
    assert cp["final_chain_hash"] == final_chain_hash
    assert cp["evidence_count"] == 3
    assert cp["checkpoint_hash"] == compute_checkpoint_hash(cp["checkpoint_payload"])

    cp_export = client.get(
        f"/api/investigations/{case_id}/evidence/checkpoints/{cp['id']}/export",
        headers=viewer_headers,
    )
    assert cp_export.status_code == 200
    exported_cp = cp_export.json()

    # Valid import matches live chain
    verify_ok = client.post(
        f"/api/investigations/{case_id}/evidence/checkpoints/verify",
        json={
            "checkpoint_format_version": exported_cp["checkpoint_format_version"],
            "checkpoint_payload": exported_cp["checkpoint_payload"],
            "checkpoint_hash": exported_cp["checkpoint_hash"],
        },
        headers=viewer_headers,
    )
    assert verify_ok.status_code == 200
    assert verify_ok.json()["comparison_status"] == CheckpointComparisonStatus.MATCHES.value
    assert verify_ok.json()["checkpoint_file_intact"] is True

    # Modified checkpoint payload triggers CANNOT_VERIFY
    tampered_payload = dict(exported_cp["checkpoint_payload"])
    tampered_payload["evidence_count"] = 999
    verify_tampered = client.post(
        f"/api/investigations/{case_id}/evidence/checkpoints/verify",
        json={
            "checkpoint_format_version": "1.0",
            "checkpoint_payload": tampered_payload,
            "checkpoint_hash": exported_cp["checkpoint_hash"],
        },
        headers=owner_headers,
    )
    assert verify_tampered.status_code == 200
    assert (
        verify_tampered.json()["comparison_status"]
        == CheckpointComparisonStatus.CANNOT_VERIFY.value
    )
    assert verify_tampered.json()["checkpoint_file_intact"] is False

    # Acknowledge external ref preserves checkpoint hash and payload
    ack = client.post(
        f"/api/investigations/{case_id}/evidence/checkpoints/{cp['id']}/acknowledge",
        json={"external_reference": "offline-usb-vault-7"},
        headers=owner_headers,
    )
    assert ack.status_code == 200
    assert ack.json()["checkpoint_hash"] == cp["checkpoint_hash"]
    assert ack.json()["external_reference"] == "offline-usb-vault-7"

    # 3. Reports include final_chain_hash, lookup counts, and checkpoint metadata in JSON and PDF
    rep_resp = client.post(
        f"/api/investigations/{case_id}/reports",
        json={"title": "Phase C Final Chain Report", "status": "FINALIZED", "analyst_notes": "Checked."},
        headers=owner_headers,
    )
    assert rep_resp.status_code == 201, rep_resp.text
    rep = rep_resp.json()
    integ = rep["report_data"]["integrity_and_limitations"]
    assert integ["investigation_id"] == case_id
    assert integ["total_evidence_count"] == 3
    assert integ["successful_lookup_count"] == 2
    assert integ["failed_lookup_count"] == 1
    assert integ["final_chain_hash"] == final_chain_hash
    assert integ["latest_checkpoint_hash"] == cp["checkpoint_hash"]
    assert integ["checkpoint_verification_status"] == "MATCHES"
    assert "BSA Section 63" not in json.dumps(rep["report_data"])

    rep_json = client.get(
        f"/api/investigations/{case_id}/reports/{rep['id']}/export?format=json",
        headers=viewer_headers,
    )
    assert rep_json.status_code == 200
    assert rep_json.json()["evidence_integrity"]["final_chain_hash"] == final_chain_hash

    rep_pdf = client.get(
        f"/api/investigations/{case_id}/reports/{rep['id']}/export?format=pdf",
        headers=viewer_headers,
    )
    assert rep_pdf.status_code == 200
    assert rep_pdf.content.startswith(b"%PDF")

    # 4. Simulate chain growth / mismatch -> historical checkpoint remains preserved and verify returns DIFFERS
    r3 = OsintLookupResult(
        lookup_id=lk.id,
        investigation_id=case_id,
        source_name="dns",
        indicator="gamma.example",
        lookup_status=OsintLookupStatus.SUCCESS.value,
        collected_at_utc=datetime(2026, 12, 19, 1, 10, 0, tzinfo=timezone.utc),
        source_reference="dns://gamma.example",
        normalized_data={"records": {"A": ["198.51.100.99"]}},
    )
    db_session.add(r3)
    db_session.commit()
    client.post(
        f"/api/investigations/{case_id}/evidence",
        json={"osint_result_id": r3.id},
        headers=owner_headers,
    )

    verify_differs = client.post(
        f"/api/investigations/{case_id}/evidence/checkpoints/verify",
        json={
            "checkpoint_format_version": "1.0",
            "checkpoint_payload": exported_cp["checkpoint_payload"],
            "checkpoint_hash": exported_cp["checkpoint_hash"],
        },
        headers=owner_headers,
    )
    assert verify_differs.status_code == 200
    assert verify_differs.json()["comparison_status"] == CheckpointComparisonStatus.DIFFERS.value

    # Historical checkpoint still untouched
    cp_history = client.get(
        f"/api/investigations/{case_id}/evidence/checkpoints",
        headers=viewer_headers,
    ).json()
    assert cp_history["total"] == 1
    assert cp_history["items"][0]["checkpoint_hash"] == cp["checkpoint_hash"]

    actions = set(db_session.scalars(select(AuditLog.action)).all())
    assert "EXPORT_GRAPHML" in actions
    assert "CREATE_EVIDENCE_CHECKPOINT" in actions
    assert "EXPORT_EVIDENCE_CHECKPOINT" in actions
    assert "ACKNOWLEDGE_EXTERNAL_CHECKPOINT" in actions
    assert "VERIFY_EXTERNAL_CHECKPOINT" in actions


def test_alembic_phase_c_upgrade_and_downgrade_isolated(tmp_path) -> None:
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import inspect

    db_path = tmp_path / "alembic_phase_c_test.db"
    db_url = f"sqlite:///{db_path}"

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")
    engine = create_engine(db_url)
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    assert "osint_raw_responses" in tables
    assert "evidence_checkpoints" in tables
    ev_cols = {c["name"] for c in insp.get_columns("evidence_records")}
    assert {"raw_response_id", "raw_response_sha256", "record_category", "lookup_status"}.issubset(
        ev_cols
    )
    engine.dispose()

    command.downgrade(cfg, "0002_phase_b")
    engine2 = create_engine(db_url)
    tables_after_down = set(inspect(engine2).get_table_names())
    assert "osint_raw_responses" not in tables_after_down
    assert "evidence_checkpoints" not in tables_after_down
    engine2.dispose()

    command.upgrade(cfg, "head")
    engine3 = create_engine(db_url)
    assert "evidence_checkpoints" in set(inspect(engine3).get_table_names())
    engine3.dispose()
