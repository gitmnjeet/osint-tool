from tests.test_graph import _register_and_login, _add_synthetic_evidence


def _case(client, ref):
    res = client.post("/api/investigations", json={
        "case_title": "Training review", "case_reference": ref,
        "case_description": "Exercise relationship review with offline records.",
        "investigation_purpose": "Check investigation-scoped review"
    })
    assert res.status_code == 201, res.text
    return res.json()["id"]


def test_case_review_isolated_and_read_only(client, db_session):
    assert client.get("/api/investigations/1/review").status_code == 401
    owner, _ = _register_and_login(client, "Review Owner", "owner@example.org", "CaseReview123!")
    case = _case(client, "DEMO-A")
    other = _case(client, "DEMO-B")
    path = f"/api/investigations/{case}/review"
    assert client.get(path).json()["links"] == []
    for cid, host in [(case, "one.example"), (case, "two.example"), (other, "outside.example")]:
        _add_synthetic_evidence(db_session, investigation_id=cid, created_by=owner["id"],
                                evidence_type="DOMAIN", source_name="dns", source_reference="dns://"+host,
                                original_indicator=host, data={"records":{"A":["192.0.2.10"]}})
    res = client.post(f"/api/investigations/{case}/correlations/run",json={})
    assert res.is_success, res.text
    response = client.get(path)
    assert response.status_code == 200
    assert "no-store" in response.headers["cache-control"]
    body = response.json()
    assert len(body["records"]) == 2 and body["links"]
    assert "outside.example" not in response.text and "normalized_data" not in response.text
    assert all(r["collected_at_utc"].endswith(("Z","+00:00")) for r in body["records"])
    assert body == client.get(path).json()
    client.cookies.clear()
    _register_and_login(client,"Different Investigator","other@example.org","CaseReview123!")
    assert client.get(path).status_code == 403


def test_no_partial_source_analysis(client,monkeypatch):
    _register_and_login(client,"Case Owner","reviewcap@example.org","CaseReview123!")
    case = _case(client,"REVIEW-CAP")
    monkeypatch.setattr("app.api.routes.case_review.MAX_ROWS",0)
    response=client.post("/api/identifiers/validate",json={
        "value":"sample.example","identifier_type":"DOMAIN",
        "investigation_id":case,"save_to_investigation":True})
    assert response.is_success, response.text
    assert client.get(f"/api/investigations/{case}/review").status_code == 422
