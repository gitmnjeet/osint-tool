import json
import socket
from types import SimpleNamespace

import dns.exception
import dns.resolver
import httpx
import pytest
from sqlalchemy import select

from app.config import Settings
from app.core.security import hash_password
from app.models.audit_log import AuditLog
from app.models.enums import IdentifierType, OsintLookupStatus, UserRole
from app.models.user import User
from app.services.osint.abuseipdb_connector import AbuseIpDbConnector
from app.services.osint.crtsh_connector import CrtShConnector
from app.services.osint.dns_connector import DnsConnector
from app.services.osint.github_connector import GitHubConnector
from app.services.osint.rdap_connector import RdapConnector
from app.services.osint.shodan_connector import ShodanInternetDbConnector
from app.services.osint.ssrf_guard import (
    SsrfBlockedError,
    validate_destination_host,
    validate_outbound_url,
)
from app.services.osint.threatfox_connector import ThreatFoxConnector
from app.services.osint.urlhaus_connector import UrlhausConnector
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


def _create_admin(db_session, email: str = "osint_admin@example.com") -> User:
    admin = User(
        full_name="OSINT Admin",
        email=email,
        password_hash=hash_password("AdminPass12345"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def test_dns_connector_success_no_match_and_timeout() -> None:
    connector = DnsConnector()
    settings = Settings()

    class FakeMx:
        preference = 10
        exchange = "mail.example.com."

    class FakeTxt:
        strings = [b"v=spf1 -all"]

    class FakeResolverSuccess:
        timeout = 5
        lifetime = 10

        def resolve(self, _domain: str, rtype: str):
            if rtype == "A":
                return ["93.184.216.34"]
            if rtype == "MX":
                return [FakeMx()]
            if rtype == "TXT":
                return [FakeTxt()]
            raise dns.resolver.NoAnswer()

    ok = connector.lookup("example.com", IdentifierType.DOMAIN, settings, resolver=FakeResolverSuccess())
    assert ok.lookup_status == OsintLookupStatus.SUCCESS
    assert ok.normalized_data["records"]["A"] == ["93.184.216.34"]
    assert ok.normalized_data["records"]["MX"][0]["exchange"] == "mail.example.com"
    assert ok.normalized_data["records"]["TXT"] == ["v=spf1 -all"]
    assert "AAAA" in ok.normalized_data["unavailable_record_types"]

    class FakeResolverNx:
        timeout = 5
        lifetime = 10

        def resolve(self, _domain: str, _rtype: str):
            raise dns.resolver.NXDOMAIN()

    nx = connector.lookup("missing.example", IdentifierType.DOMAIN, settings, resolver=FakeResolverNx())
    assert nx.lookup_status == OsintLookupStatus.NO_MATCH

    class FakeResolverTimeout:
        timeout = 5
        lifetime = 10

        def resolve(self, _domain: str, _rtype: str):
            raise dns.exception.Timeout()

    err = connector.lookup("slow.example", IdentifierType.DOMAIN, settings, resolver=FakeResolverTimeout())
    assert err.lookup_status == OsintLookupStatus.ERROR


def test_rdap_connector_strips_registrant_pii_and_handles_404() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "missing.example" in str(request.url):
            return httpx.Response(404, json={"errorCode": 404})
        return httpx.Response(
            200,
            json={
                "ldhName": "example.com",
                "status": ["client transfer prohibited"],
                "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
                "events": [
                    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                ],
                "entities": [
                    {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "IANA Registrar"]]]},
                    {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Private Person"], ["email", {}, "text", "private@person.test"]]]},
                ],
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    connector = RdapConnector()
    settings = Settings()

    ok = connector.lookup("example.com", IdentifierType.DOMAIN, settings, client=client)
    assert ok.lookup_status == OsintLookupStatus.SUCCESS
    assert ok.normalized_data["registrar"] == "IANA Registrar"
    assert ok.normalized_data["nameservers"] == ["a.iana-servers.net"]
    serialized = json.dumps(ok.normalized_data)
    assert "private@person.test" not in serialized
    assert "Private Person" not in serialized

    no_match = connector.lookup("missing.example", IdentifierType.DOMAIN, settings, client=client)
    assert no_match.lookup_status == OsintLookupStatus.NO_MATCH


def test_crtsh_normalization_and_deduplication() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "common_name": "Example.COM",
                    "name_value": "example.com\nwww.example.com",
                    "issuer_name": "C=US, O=DigiCert Inc",
                    "not_before": "2026-01-01T00:00:00",
                    "not_after": "2027-01-01T00:00:00",
                    "serial_number": "abc123",
                },
                {
                    "common_name": "example.com",
                    "name_value": "www.example.com",
                    "issuer_name": "C=US, O=DigiCert Inc",
                    "not_before": "2026-01-01T00:00:00",
                    "not_after": "2027-01-01T00:00:00",
                    "serial_number": "abc123",
                },
            ],
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = CrtShConnector().lookup("example.com", IdentifierType.DOMAIN, Settings(), client=client)
    assert res.lookup_status == OsintLookupStatus.SUCCESS
    assert res.normalized_data["certificate_count"] == 1
    assert res.normalized_data["unique_names"] == ["example.com", "www.example.com"]


def test_github_connector_success_and_rate_limit() -> None:
    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer test-gh-token"
        return httpx.Response(
            200,
            json={
                "total_count": 1,
                "items": [
                    {
                        "full_name": "org/sample-repo",
                        "html_url": "https://github.com/org/sample-repo",
                        "description": "Technical research repo",
                        "language": "Python",
                        "stargazers_count": 12,
                        "updated_at": "2026-10-01T00:00:00Z",
                    }
                ],
            },
        )

    ok_client = httpx.Client(transport=httpx.MockTransport(ok_handler))
    settings_with_token = Settings(github_token="test-gh-token")
    ok = GitHubConnector().lookup(
        "example.com", IdentifierType.DOMAIN, settings_with_token, client=ok_client
    )
    assert ok.lookup_status == OsintLookupStatus.SUCCESS
    assert ok.normalized_data["repositories"][0]["full_name"] == "org/sample-repo"
    assert "test-gh-token" not in json.dumps(ok.normalized_data)

    def rate_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, json={"message": "limit"})

    rl_client = httpx.Client(transport=httpx.MockTransport(rate_handler))
    rl = GitHubConnector().lookup("example.com", IdentifierType.DOMAIN, Settings(), client=rl_client)
    assert rl.lookup_status == OsintLookupStatus.RATE_LIMITED


def test_shodan_urlhaus_and_threatfox_connectors() -> None:
    # Shodan InternetDB
    def shodan_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("1.1.1.1"):
            return httpx.Response(404, json={"detail": "No information available"})
        return httpx.Response(
            200,
            json={"ip": "8.8.8.8", "ports": [53, 443], "hostnames": ["dns.google"], "vulns": []},
        )

    shodan_client = httpx.Client(transport=httpx.MockTransport(shodan_handler))
    s_ok = ShodanInternetDbConnector().lookup(
        "8.8.8.8", IdentifierType.IP_ADDRESS, Settings(), client=shodan_client
    )
    assert s_ok.lookup_status == OsintLookupStatus.SUCCESS
    assert s_ok.normalized_data["ports"] == [53, 443]
    s_nm = ShodanInternetDbConnector().lookup(
        "1.1.1.1", IdentifierType.IP_ADDRESS, Settings(), client=shodan_client
    )
    assert s_nm.lookup_status == OsintLookupStatus.NO_MATCH

    # URLhaus match & no_results
    def urlhaus_handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        if "clean.example" in body:
            return httpx.Response(200, json={"query_status": "no_results"})
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "id": "123",
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
                "url_status": "online",
                "threat": "malware_download",
                "tags": ["exe"],
            },
        )

    uh_client = httpx.Client(transport=httpx.MockTransport(urlhaus_handler))
    uh_match = UrlhausConnector().lookup(
        "https://bad.example/payload.bin", IdentifierType.URL, Settings(), client=uh_client
    )
    assert uh_match.lookup_status == OsintLookupStatus.SUCCESS
    assert uh_match.normalized_data["matched"] is True

    uh_nomatch = UrlhausConnector().lookup(
        "https://clean.example/", IdentifierType.URL, Settings(), client=uh_client
    )
    assert uh_nomatch.lookup_status == OsintLookupStatus.NO_MATCH

    # ThreatFox
    def tf_handler(request: httpx.Request) -> httpx.Response:
        data = json.loads(request.content.decode("utf-8"))
        if data.get("search_term") == "unknown.example":
            return httpx.Response(200, json={"query_status": "no_result"})
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "id": "99",
                        "ioc": "bad.example",
                        "ioc_type": "domain",
                        "threat_type": "botnet_cc",
                        "confidence_level": 75,
                    }
                ],
            },
        )

    tf_client = httpx.Client(transport=httpx.MockTransport(tf_handler))
    tf_ok = ThreatFoxConnector().lookup("bad.example", IdentifierType.DOMAIN, Settings(), client=tf_client)
    assert tf_ok.lookup_status == OsintLookupStatus.SUCCESS
    assert tf_ok.normalized_data["matches"][0]["confidence_level"] == 75
    tf_nm = ThreatFoxConnector().lookup("unknown.example", IdentifierType.DOMAIN, Settings(), client=tf_client)
    assert tf_nm.lookup_status == OsintLookupStatus.NO_MATCH


def test_optional_api_keys_missing_and_timeout_handling() -> None:
    empty_settings = Settings(abuseipdb_api_key="", virustotal_api_key="")
    ab = AbuseIpDbConnector().lookup("8.8.8.8", IdentifierType.IP_ADDRESS, empty_settings)
    vt = VirusTotalConnector().lookup("example.com", IdentifierType.DOMAIN, empty_settings)
    assert ab.lookup_status == OsintLookupStatus.UNAVAILABLE
    assert vt.lookup_status == OsintLookupStatus.UNAVAILABLE

    def timeout_handler(_request: httpx.Request):
        raise httpx.ReadTimeout("simulated timeout")

    timeout_client = httpx.Client(transport=httpx.MockTransport(timeout_handler))
    vt_with_key = Settings(virustotal_api_key="super-secret-vt-key")
    vt_timeout = VirusTotalConnector().lookup(
        "example.com", IdentifierType.DOMAIN, vt_with_key, client=timeout_client
    )
    assert vt_timeout.lookup_status == OsintLookupStatus.ERROR
    assert "super-secret-vt-key" not in (vt_timeout.error_message or "")


def test_ssrf_protections_direct_and_api(client, monkeypatch) -> None:
    # 1. Direct SSRF guard blocks non-HTTPS, embedded creds, unapproved host, and private DNS resolutions
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("http://rdap.org/domain/example.com")
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("https://user:pass@rdap.org/domain/example.com")
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("https://169.254.169.254/latest/meta-data/")
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url("https://evil.attacker.example/hook")

    def fake_getaddrinfo_private(_host, _port, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_private)
    with pytest.raises(SsrfBlockedError):
        validate_destination_host("rdap.org", 443)

    # 2. API rejects private/loopback/reserved IPs and local URLs
    _, token = _register_and_login(client, "SSRF Tester", "ssrf@example.com", "Password123")
    headers = {"Authorization": f"Bearer {token}"}

    for blocked_indicator in ("127.0.0.1", "10.0.0.1", "::1", "http://127.0.0.1:8080/admin", "http://localhost/test"):
        resp = client.post(
            "/api/osint/lookup",
            json={"value": blocked_indicator},
            headers=headers,
        )
        assert resp.status_code == 400, blocked_indicator
        assert resp.json()["error"]["code"] == "SSRF_BLOCKED"


def test_osint_api_authz_partial_failures_dedup_and_audit(client, db_session, monkeypatch) -> None:
    # Require authentication
    assert client.get("/api/osint/sources").status_code == 401
    assert client.post("/api/osint/lookup", json={"value": "8.8.8.8"}).status_code == 401

    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    _, owner_token = _register_and_login(client, "Owner", "osint_owner@example.com", "Password123")
    _, outsider_token = _register_and_login(
        client, "Outsider", "osint_outsider@example.com", "Password123"
    )
    viewer, viewer_token = _register_and_login(
        client, "Viewer", "osint_viewer@example.com", "Password123"
    )
    client.patch(
        f"/api/users/{viewer['id']}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )

    case = client.post(
        "/api/investigations",
        json={
            "case_title": "Passive OSINT Case",
            "case_description": "Authorized passive technical lookup verification.",
            "case_reference": "CASE-OSINT-01",
            "investigation_purpose": "Authorized threat intelligence triage for defensive operations",
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    ).json()
    case_id = case["id"]

    client.post(
        f"/api/investigations/{case_id}/members",
        json={"user_id": viewer["id"], "permission": "VIEWER"},
        headers={"Authorization": f"Bearer {owner_token}"},
    )

    # Mock connectors so zero real third-party network calls occur
    from app.services.osint.connector_registry import get_connector

    shodan = get_connector("shodan_internetdb")
    threatfox = get_connector("threatfox")
    abuseipdb = get_connector("abuseipdb")

    monkeypatch.setattr(
        shodan,
        "lookup",
        lambda indicator, identifier_type, settings, client=None: shodan._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=f"https://internetdb.shodan.io/{indicator}",
            normalized_data={"ip": indicator, "ports": [53]},
        ),
    )
    monkeypatch.setattr(
        threatfox,
        "lookup",
        lambda indicator, identifier_type, settings, client=None: threatfox._build_output(
            indicator=indicator,
            status=OsintLookupStatus.ERROR,
            source_reference="https://threatfox-api.abuse.ch/api/v1/",
            error_message="Simulated connector timeout",
        ),
    )
    monkeypatch.setattr(
        abuseipdb,
        "lookup",
        lambda indicator, identifier_type, settings, client=None: abuseipdb._build_output(
            indicator=indicator,
            status=OsintLookupStatus.UNAVAILABLE,
            source_reference="https://api.abuseipdb.com/api/v2/check",
            error_message="ABUSEIPDB_API_KEY is not configured.",
        ),
    )

    # Partial failure still succeeds and preserves all statuses
    lookup_resp = client.post(
        "/api/osint/lookup",
        json={
            "value": "8.8.8.8",
            "sources": ["shodan_internetdb", "threatfox", "abuseipdb"],
            "investigation_id": case_id,
            "save_to_investigation": True,
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert lookup_resp.status_code == 200, lookup_resp.text
    body = lookup_resp.json()
    lookup_id = body["id"]
    assert body["saved_to_investigation"] is True
    assert body["deduplicated"] is False
    statuses = {r["source_name"]: r["lookup_status"] for r in body["results"]}
    assert statuses == {
        "shodan_internetdb": "SUCCESS",
        "threatfox": "ERROR",
        "abuseipdb": "UNAVAILABLE",
    }

    # Duplicate request within window is deduplicated
    dup_resp = client.post(
        "/api/osint/lookup",
        json={
            "value": "8.8.8.8",
            "sources": ["shodan_internetdb", "threatfox", "abuseipdb"],
            "investigation_id": case_id,
            "save_to_investigation": True,
        },
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert dup_resp.status_code == 200
    assert dup_resp.json()["deduplicated"] is True
    assert dup_resp.json()["id"] == lookup_id

    # Outsider cannot read lookup or list case lookups; VIEWER can read but cannot save
    assert (
        client.get(
            f"/api/osint/lookup/{lookup_id}",
            headers={"Authorization": f"Bearer {outsider_token}"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/investigations/{case_id}/osint-lookups",
            headers={"Authorization": f"Bearer {outsider_token}"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/osint/lookup/{lookup_id}",
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/osint/lookup",
            json={
                "value": "8.8.8.8",
                "sources": ["shodan_internetdb"],
                "investigation_id": case_id,
                "save_to_investigation": True,
            },
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 403
    )

    # Audit log recorded OSINT actions
    actions = set(db_session.scalars(select(AuditLog.action)).all())
    assert "OSINT_LOOKUP_EXECUTED" in actions
    assert "OSINT_LOOKUP_DEDUPLICATED" in actions
