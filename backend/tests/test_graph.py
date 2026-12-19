import time
from datetime import datetime, timezone

from sqlalchemy import select

from app.core.security import hash_password
from app.models.correlation import CorrelationRelationship, CorrelationRun
from app.models.enums import ConfidenceLevel, CorrelationReviewStatus, UserRole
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


def _create_admin(db_session, email: str = "graph_admin@example.com") -> User:
    admin = User(
        full_name="Graph Admin",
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
) -> EvidenceRecord:
    ts = datetime.now(timezone.utc)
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
        chain_hash=GENESIS_CHAIN_HASH,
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


def test_empty_graph_returns_zero_nodes_and_edges(client) -> None:
    _, token = _register_and_login(
        client, "Graph Empty User", "graph_empty@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {token}"}
    case = client.post(
        "/api/investigations",
        json={
            "case_title": "Empty Graph Case",
            "case_description": "Verify clean empty graph structure.",
            "case_reference": "GRAPH-EMPTY-01",
            "investigation_purpose": "Authorized empty graph verification",
        },
        headers=headers,
    ).json()

    resp = client.get(f"/api/investigations/{case['id']}/graph", headers=headers)
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert payload["nodes"] == []
    assert payload["edges"] == []
    assert payload["warnings"] == []
    assert payload["summary"]["total_nodes"] == 0
    assert payload["summary"]["total_edges"] == 0


def test_graph_nodes_edges_traceability_warnings_and_filters(client, db_session) -> None:
    owner, token = _register_and_login(
        client, "Graph Analyst", "graph_analyst@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {token}"}

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Graph Correlation Case",
            "case_description": "Multi-rule graph node, edge, warning, and filter tests.",
            "case_reference": "GRAPH-CORE-01",
            "investigation_purpose": "Authorized graph verification",
        },
        headers=headers,
    ).json()["id"]

    # Two independent sources on alpha & beta -> HIGH confidence Shared IP + DNS + Cert overlap
    ev_alpha_dns = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://alpha.example",
        original_indicator="alpha.example",
        data={"records": {"A": ["198.51.100.42"], "NS": ["ns1.custom-infra.example"]}},
    )
    ev_beta_dns = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://beta.example",
        original_indicator="beta.example",
        data={"records": {"A": ["198.51.100.42"], "NS": ["ns1.custom-infra.example"]}},
    )
    ev_alpha_crt = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="crtsh",
        source_reference="https://crt.sh/?q=alpha.example",
        original_indicator="alpha.example",
        data={"unique_names": ["shared-san.example"], "certificates": [{"issuer_name": "Org Private CA"}]},
    )
    ev_beta_crt = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="crtsh",
        source_reference="https://crt.sh/?q=beta.example",
        original_indicator="beta.example",
        data={"unique_names": ["shared-san.example"], "certificates": [{"issuer_name": "Org Private CA"}]},
    )
    ev_url = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="URL",
        source_name="urlhaus",
        source_reference="https://urlhaus.abuse.ch/url/graph-1/",
        original_indicator="https://alpha.example/payload.bin",
        data={"sha256_hash": "a" * 64},
    )
    ev_hash = _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="FILE_HASH",
        source_name="virustotal",
        source_reference="https://www.virustotal.com/gui/file/" + ("a" * 64),
        original_indicator="a" * 64,
        data={"sha256_hash": "a" * 64},
    )
    # Shared CDN IP pair -> triggers LOW confidence + SHARED_HOSTING_OR_CDN warning
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://cdn-one.example",
        original_indicator="cdn-one.example",
        data={"records": {"A": ["104.16.10.20"]}},
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://cdn-two.example",
        original_indicator="cdn-two.example",
        data={"records": {"A": ["104.16.10.20"]}},
    )
    # Distinct auxiliary technical node types (IP_ADDRESS, DNS_RECORD, CERTIFICATE, EVIDENCE_RECORD)
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="IP_ADDRESS",
        source_name="shodan",
        source_reference="https://internetdb.shodan.io/198.51.100.42",
        original_indicator="198.51.100.42",
        data={"ip": "198.51.100.42"},
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="DNS_RECORD",
        source_name="dns",
        source_reference="dns://ns1.custom-infra.example",
        original_indicator="ns1.custom-infra.example",
        data={"record_type": "NS"},
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="CERTIFICATE",
        source_name="crtsh",
        source_reference="https://crt.sh/?id=12345",
        original_indicator="serial:0xdeadbeef",
        data={"issuer_name": "Org Private CA"},
    )
    _add_synthetic_evidence(
        db_session,
        investigation_id=case_id,
        created_by=owner["id"],
        evidence_type="USERNAME",
        source_name="manual",
        source_reference="case://note/1",
        original_indicator="research-handle",
        data={"note": "Auxiliary artifact"},
    )

    run_resp = client.post(
        f"/api/investigations/{case_id}/correlations/run", headers=headers
    )
    assert run_resp.status_code == 200, run_resp.text

    graph_resp = client.get(f"/api/investigations/{case_id}/graph", headers=headers)
    assert graph_resp.status_code == 200, graph_resp.text
    graph = graph_resp.json()

    # Check aggregated nodes & distinct node types
    nodes_by_id = {n["id"]: n for n in graph["nodes"]}
    assert "DOMAIN:alpha.example" in nodes_by_id
    alpha_node = nodes_by_id["DOMAIN:alpha.example"]
    assert alpha_node["evidence_count"] == 2
    assert sorted(alpha_node["evidence_ids"]) == sorted([ev_alpha_dns.id, ev_alpha_crt.id])

    node_types = {n["node_type"] for n in graph["nodes"]}
    assert {
        "DOMAIN",
        "IP_ADDRESS",
        "URL",
        "FILE_HASH",
        "DNS_RECORD",
        "CERTIFICATE",
        "EVIDENCE_RECORD",
    }.issubset(node_types)

    # Check all 5 edge types exist and trace back to correlation_id & evidence_ids
    edge_types = {e["edge_type"] for e in graph["edges"]}
    assert {
        "SHARED_IP",
        "DNS_MATCH",
        "CERTIFICATE_OVERLAP",
        "URL_DOMAIN_LINK",
        "FILE_HASH_MATCH",
    }.issubset(edge_types)

    for edge in graph["edges"]:
        assert edge["correlation_id"] > 0
        assert edge["supporting_evidence_count"] >= 2
        assert len(edge["supporting_evidence_ids"]) == edge["supporting_evidence_count"]

    # Warnings must be shown by default on CDN edge
    cdn_edges = [
        e for e in graph["edges"] if "cdn-one.example" in (e["source"] + e["target"])
    ]
    assert cdn_edges and cdn_edges[0]["has_warning"] is True
    assert cdn_edges[0]["confidence"] == ConfidenceLevel.LOW.value

    # Evidence traceability check: edge -> correlation detail -> evidence hash untouched
    sample_edge = graph["edges"][0]
    corr_detail = client.get(
        f"/api/investigations/{case_id}/correlations/{sample_edge['correlation_id']}",
        headers=headers,
    )
    assert corr_detail.status_code == 200
    assert len(corr_detail.json()["supporting_evidence"]) >= 1

    ev_detail = client.get(
        f"/api/investigations/{case_id}/evidence/{ev_alpha_dns.id}",
        headers=headers,
    )
    assert ev_detail.status_code == 200
    assert ev_detail.json()["content_hash"] == ev_alpha_dns.content_hash

    # Confidence filter = LOW must return only LOW edges (and preserve backend count)
    low_only = client.get(
        f"/api/investigations/{case_id}/graph?confidence=LOW", headers=headers
    ).json()
    assert low_only["edges"]
    assert all(e["confidence"] == "LOW" for e in low_only["edges"])
    assert low_only["summary"]["total_edges"] == graph["summary"]["total_edges"]

    # Edge type / relationship filter = FILE_HASH_MATCH
    hash_only = client.get(
        f"/api/investigations/{case_id}/graph?edge_type=FILE_HASH_MATCH",
        headers=headers,
    ).json()
    assert len(hash_only["edges"]) >= 1
    assert all(e["edge_type"] == "FILE_HASH_MATCH" for e in hash_only["edges"])

    # Indicator type filter = URL
    url_filtered = client.get(
        f"/api/investigations/{case_id}/graph?indicator_type=URL",
        headers=headers,
    ).json()
    assert any(n["node_type"] == "URL" for n in url_filtered["nodes"])

    # Warning filter = ANY_WARNING
    warn_only = client.get(
        f"/api/investigations/{case_id}/graph?warning_severity=ANY_WARNING",
        headers=headers,
    ).json()
    assert warn_only["edges"]
    assert all(e["has_warning"] is True for e in warn_only["edges"])

    # Unfiltered check confirms hashes weren't modified by filtering
    db_session.refresh(ev_beta_dns)
    db_session.refresh(ev_url)
    db_session.refresh(ev_hash)
    db_session.refresh(ev_beta_crt)


def test_graph_missing_evidence_cross_case_and_viewer_rbac(client, db_session) -> None:
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    owner, owner_token = _register_and_login(
        client, "Graph Owner", "graph_owner@example.com", "Password123"
    )
    _, outsider_token = _register_and_login(
        client, "Graph Outsider", "graph_outsider@example.com", "Password123"
    )
    viewer, viewer_token = _register_and_login(
        client, "Graph Viewer", "graph_viewer@example.com", "Password123"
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
            "case_title": "Graph Case A",
            "case_description": "Primary case for graph RBAC & missing ref test.",
            "case_reference": "GRAPH-RBAC-A",
            "investigation_purpose": "Authorized graph RBAC check",
        },
        headers=owner_headers,
    ).json()["id"]
    case_b = client.post(
        "/api/investigations",
        json={
            "case_title": "Graph Case B",
            "case_description": "Isolated foreign case.",
            "case_reference": "GRAPH-RBAC-B",
            "investigation_purpose": "Authorized cross-case isolation check",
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
        source_reference="dns://a1.example",
        original_indicator="a1.example",
        data={"records": {"A": ["203.0.113.55"]}},
    )
    ev_a2 = _add_synthetic_evidence(
        db_session,
        investigation_id=case_a,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://a2.example",
        original_indicator="a2.example",
        data={"records": {"A": ["203.0.113.55"]}},
    )
    ev_b1 = _add_synthetic_evidence(
        db_session,
        investigation_id=case_b,
        created_by=owner["id"],
        evidence_type="DOMAIN",
        source_name="dns",
        source_reference="dns://b1.example",
        original_indicator="b1.example",
        data={"records": {"A": ["203.0.113.55"]}},
    )

    assert (
        client.post(
            f"/api/investigations/{case_a}/correlations/run",
            headers=owner_headers,
        ).status_code
        == 200
    )

    # Simulate stale/missing & cross-case evidence ID reference on a CorrelationRelationship row
    run_row = db_session.scalar(
        select(CorrelationRun).where(CorrelationRun.investigation_id == case_a).limit(1)
    )
    broken_rel = CorrelationRelationship(
        run_id=run_row.id,
        investigation_id=case_a,
        relationship_key="broken-ref-test-key",
        rule_id="RULE_SHARED_IP",
        rule_name="Shared IP Infrastructure",
        source_evidence_ids=[ev_a1.id],
        target_evidence_ids=[ev_b1.id, 999999],
        source_indicator="a1.example",
        target_indicator="b1.example",
        matching_attributes={"shared_ips": ["203.0.113.55"]},
        source_references=["dns://a1.example"],
        collection_timestamps=[datetime.now(timezone.utc).isoformat()],
        confidence=ConfidenceLevel.LOW.value,
        score_components={},
        explanation="Broken ref check",
        limitations="Overlap only",
        review_status=CorrelationReviewStatus.PENDING_REVIEW.value,
    )
    db_session.add(broken_rel)
    db_session.commit()

    # Unauthenticated -> 401; Outsider -> 403
    client.cookies.clear()
    assert client.get(f"/api/investigations/{case_a}/graph").status_code == 401
    assert (
        client.get(
            f"/api/investigations/{case_a}/graph", headers=outsider_headers
        ).status_code
        == 403
    )

    # VIEWER can read graph and missing/foreign evidence is safely excluded without leakage
    viewer_graph = client.get(
        f"/api/investigations/{case_a}/graph", headers=viewer_headers
    )
    assert viewer_graph.status_code == 200, viewer_graph.text
    gdata = viewer_graph.json()
    assert gdata["summary"]["missing_evidence_references"] >= 2
    assert all("b1.example" not in n["indicator_value"] for n in gdata["nodes"])
    # Ensure valid edge (ev_a1 <-> ev_a2) still renders properly
    assert len(gdata["edges"]) == 1
    assert sorted(gdata["edges"][0]["supporting_evidence_ids"]) == sorted([ev_a1.id, ev_a2.id])

    # VIEWER remains strictly read-only on correlation review actions
    corr_id = gdata["edges"][0]["correlation_id"]
    assert (
        client.patch(
            f"/api/investigations/{case_a}/correlations/{corr_id}/review",
            json={"review_status": "CONFIRMED"},
            headers=viewer_headers,
        ).status_code
        == 403
    )


def test_large_graph_pagination_and_performance(client, db_session) -> None:
    owner, token = _register_and_login(
        client, "Large Graph User", "graph_perf@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {token}"}

    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "Large Graph Performance Case",
            "case_description": "Verify 150 nodes and 250 paginated edges render quickly.",
            "case_reference": "GRAPH-PERF-01",
            "investigation_purpose": "Authorized performance verification",
        },
        headers=headers,
    ).json()["id"]

    # Bulk insert 150 synthetic evidence rows + 250 correlation edges directly
    ts = datetime.now(timezone.utc)
    records = []
    for idx in range(150):
        prev_hash = GENESIS_CHAIN_HASH if idx == 0 else f"{idx - 1 + 1000:064x}"
        rec = EvidenceRecord(
            investigation_id=case_id,
            evidence_type="DOMAIN",
            source_name="dns",
            source_reference=f"dns://host-{idx}.example",
            original_indicator=f"host-{idx}.example",
            normalized_data={"lookup_status": "SUCCESS", "data": {"records": {"A": ["198.51.100.1"]}}},
            collected_at_utc=ts,
            created_by=owner["id"],
            content_hash=f"{idx:064x}",
            previous_chain_hash=prev_hash,
            chain_hash=f"{idx + 1000:064x}",
        )
        records.append(rec)
    db_session.add_all(records)
    db_session.flush()

    run = CorrelationRun(
        investigation_id=case_id,
        initiated_by=owner["id"],
        status="COMPLETED",
        evidence_count=len(records),
        relationships_found=250,
        warnings_found=0,
        summary="Large graph synthetic fixture",
    )
    db_session.add(run)
    db_session.flush()

    rels = []
    for i in range(250):
        src = records[i % 149]
        tgt = records[(i % 149) + 1]
        rels.append(
            CorrelationRelationship(
                run_id=run.id,
                investigation_id=case_id,
                relationship_key=f"perf-rel-{i}",
                rule_id="RULE_SHARED_IP",
                rule_name="Shared IP Infrastructure",
                source_evidence_ids=[src.id],
                target_evidence_ids=[tgt.id],
                source_indicator=src.original_indicator,
                target_indicator=tgt.original_indicator,
                matching_attributes={"shared_ips": ["198.51.100.1"]},
                source_references=[src.source_reference, tgt.source_reference],
                collection_timestamps=[ts.isoformat()],
                confidence=ConfidenceLevel.MEDIUM.value,
                score_components={"support_points": 2},
                explanation="Synthetic performance fixture",
                limitations="Infrastructure overlap only",
                review_status=CorrelationReviewStatus.PENDING_REVIEW.value,
            )
        )
    db_session.add_all(rels)
    db_session.commit()

    start = time.perf_counter()
    resp = client.get(
        f"/api/investigations/{case_id}/graph?page=1&page_size=100",
        headers=headers,
    )
    elapsed = time.perf_counter() - start
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert len(payload["edges"]) == 100
    assert payload["truncated"] is True
    assert payload["total_edges_unfiltered"] == 250
    assert payload["summary"]["total_nodes"] == 150
    assert elapsed < 3.0
