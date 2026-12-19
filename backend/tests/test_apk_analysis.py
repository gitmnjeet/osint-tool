import datetime as dt
import hashlib
import io
import os
import struct
import zipfile
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from app.config import get_settings
from app.core.security import hash_password
from app.models.audit_log import AuditLog
from app.models.enums import UserRole
from app.models.user import User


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


def _create_admin(db_session, email: str = "apk_admin@example.com") -> User:
    admin = User(
        full_name="APK Admin",
        email=email,
        password_hash=hash_password("AdminPass12345"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def _build_minimal_binary_axml() -> bytes:
    """Construct a valid little-endian compiled Android Binary XML (AXML) manifest."""
    strings = [
        "manifest",
        "package",
        "com.tracesutra.binarydemo",
        "versionName",
        "2.4.1",
        "versionCode",
        "uses-sdk",
        "minSdkVersion",
        "targetSdkVersion",
        "uses-permission",
        "name",
        "android.permission.READ_SMS",
        "android.permission.INTERNET",
        "application",
        "activity",
        "com.tracesutra.binarydemo.MainActivity",
        "meta-data",
        "value",
        "https://Binary-C2.example.org:443/beacon",
    ]
    idx = {s: i for i, s in enumerate(strings)}

    # Encode UTF-16LE string pool
    pool_blob = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(pool_blob))
        enc = s.encode("utf-16le")
        pool_blob += struct.pack("<H", len(s)) + enc + b"\x00\x00"
    while len(pool_blob) % 4 != 0:
        pool_blob += b"\x00"

    sp_header_size = 28
    strings_offset = sp_header_size + len(offsets) * 4
    sp_size = strings_offset + len(pool_blob)
    sp_chunk = (
        struct.pack(
            "<HHIIIIII",
            0x0001,  # CHUNK_STRING_POOL
            sp_header_size,
            sp_size,
            len(strings),
            0,  # styleCount
            0,  # flags (UTF-16)
            strings_offset,
            0,
        )
        + b"".join(struct.pack("<I", o) for o in offsets)
        + bytes(pool_blob)
    )

    def _start_elem(tag: str, attrs: list[tuple[str, int, int, int]]) -> bytes:
        # attrs: (attr_name, raw_val_str_idx, val_type, data)
        attr_bytes = bytearray()
        for a_name, raw_idx, vtype, data in attrs:
            attr_bytes += struct.pack(
                "<IIIHBB I".replace(" ", ""),
                0xFFFFFFFF,
                idx[a_name],
                raw_idx,
                8,  # res0/size=8
                0,  # res0=0
                vtype,
                data,
            )
        chunk_size = 36 + len(attr_bytes)
        return (
            struct.pack(
                "<HHIIIIIIHHHH",
                0x0102,  # CHUNK_XML_START_ELEMENT
                16,
                chunk_size,
                1,
                0xFFFFFFFF,
                0xFFFFFFFF,
                idx[tag],
                20,  # attrStart relative to header (16 + 20 = 36)
                20,  # attrSize
                len(attrs),
                0,
                0,
            )
            + bytes(attr_bytes)
        )

    TYPE_STR = 0x03
    TYPE_INT = 0x10

    elems = (
        _start_elem(
            "manifest",
            [
                ("package", idx["com.tracesutra.binarydemo"], TYPE_STR, idx["com.tracesutra.binarydemo"]),
                ("versionName", idx["2.4.1"], TYPE_STR, idx["2.4.1"]),
                ("versionCode", 0xFFFFFFFF, TYPE_INT, 24),
            ],
        )
        + _start_elem(
            "uses-sdk",
            [
                ("minSdkVersion", 0xFFFFFFFF, TYPE_INT, 26),
                ("targetSdkVersion", 0xFFFFFFFF, TYPE_INT, 34),
            ],
        )
        + _start_elem(
            "uses-permission",
            [("name", idx["android.permission.READ_SMS"], TYPE_STR, idx["android.permission.READ_SMS"])],
        )
        + _start_elem(
            "uses-permission",
            [("name", idx["android.permission.INTERNET"], TYPE_STR, idx["android.permission.INTERNET"])],
        )
        + _start_elem("application", [])
        + _start_elem(
            "activity",
            [
                (
                    "name",
                    idx["com.tracesutra.binarydemo.MainActivity"],
                    TYPE_STR,
                    idx["com.tracesutra.binarydemo.MainActivity"],
                )
            ],
        )
        + _start_elem(
            "meta-data",
            [
                ("name", idx["manifest"], TYPE_STR, idx["manifest"]),
                (
                    "value",
                    idx["https://Binary-C2.example.org:443/beacon"],
                    TYPE_STR,
                    idx["https://Binary-C2.example.org:443/beacon"],
                ),
            ],
        )
    )

    total_size = 8 + len(sp_chunk) + len(elems)
    return struct.pack("<HHI", 0x0003, 8, total_size) + sp_chunk + elems


def _build_synthetic_cert_rsa() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "TraceSutra Synthetic Signer"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TraceSutra QA"),
        ]
    )
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(0x1234ABCD)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"synthetic-apk-manifest")
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    )


def _build_synthetic_apk(
    *,
    binary_manifest: bool = False,
    extra_entries: dict[str, bytes] | None = None,
) -> bytes:
    buf = io.BytesIO()
    manifest_bytes = (
        _build_minimal_binary_axml()
        if binary_manifest
        else (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="com.tracesutra.synthetic" android:versionCode="12" android:versionName="1.2.0">'
            '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />'
            '<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />'
            '<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />'
            '<uses-permission android:name="android.permission.INTERNET" />'
            '<application android:label="SyntheticTelemetry" android:allowBackup="false">'
            '<activity android:name="com.tracesutra.synthetic.MainActivity" />'
            '<service android:name="com.tracesutra.synthetic.SyncService" />'
            '<receiver android:name="com.tracesutra.synthetic.BootReceiver" />'
            '<provider android:name="com.tracesutra.synthetic.DocProvider" />'
            '<meta-data android:name="telemetry_endpoint" android:value="HTTPS://Telemetry.Example.NET:443/v1/ping" />'
            "</application>"
            "</manifest>"
        ).encode("utf-8")
    )

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        zf.writestr("META-INF/CERT.RSA", _build_synthetic_cert_rsa())
        zf.writestr(
            "classes.dex",
            b"dex\n035\x00\x00\x00http://telemetry.example.net/v1/ping\x00https://beacon.infra-test.org/collect\x00203.0.113.77\x00203.0.113.77\x00",
        )
        if extra_entries:
            for name, content in extra_entries.items():
                zf.writestr(name, content)
    return buf.getvalue()


def test_valid_apk_parsing_binary_axml_and_determinism(client, monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(get_settings(), "apk_storage_dir", str(tmp_path / "apk_store"))
    _, token = _register_and_login(
        client, "APK Analyst", "apk_analyst@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {token}"}
    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "APK Binary Parse Case",
            "case_description": "Verify binary AXML, cert parsing, and SHA-256 determinism.",
            "case_reference": "APK-BIN-01",
            "investigation_purpose": "Authorized static APK inspection verification",
        },
        headers=headers,
    ).json()["id"]

    apk_bytes = _build_synthetic_apk(binary_manifest=True)
    expected_sha256 = hashlib.sha256(apk_bytes).hexdigest()

    # Ensure static analysis performs zero outbound network requests (neither httpx.AsyncClient nor socket/urllib)
    with (
        patch("httpx.AsyncClient.request", side_effect=AssertionError("Network call prohibited")),
        patch("socket.create_connection", side_effect=AssertionError("Socket call prohibited")),
        patch("urllib.request.urlopen", side_effect=AssertionError("Urllib call prohibited")),
    ):
        resp1 = client.post(
            f"/api/investigations/{case_id}/apk-analysis",
            files={"file": ("../../unsafe/evil-sample.apk", apk_bytes, "application/vnd.android.package-archive")},
            headers=headers,
        )
        resp2 = client.post(
            f"/api/investigations/{case_id}/apk-analysis",
            files={"file": ("clean_copy.apk", apk_bytes, "application/vnd.android.package-archive")},
            headers=headers,
        )

    assert resp1.status_code == 201, resp1.text
    assert resp2.status_code == 201, resp2.text
    d1 = resp1.json()
    d2 = resp2.json()

    assert d1["sha256_hash"] == expected_sha256
    assert d2["sha256_hash"] == expected_sha256
    assert d1["original_filename"] == "evil-sample.apk"
    assert d1["package_name"] == "com.tracesutra.binarydemo"
    assert d1["version_name"] == "2.4.1"
    assert d1["version_code"] == "24"
    assert d1["min_sdk"] == "26"
    assert d1["target_sdk"] == "34"
    assert "android.permission.READ_SMS" in d1["declared_permissions"]
    assert len(d1["signing_certificates"]) == 1
    assert "TraceSutra Synthetic Signer" in d1["signing_certificates"][0]["subject"]

    # High-attention permission + static limitation present
    sms_findings = [
        pf for pf in d1["permission_findings"] if pf["permission_name"] == "android.permission.READ_SMS"
    ]
    assert sms_findings and sms_findings[0]["severity"] == "HIGH"
    assert "does not verify runtime invocation" in sms_findings[0]["limitation"]

    # Indicators normalized & deduplicated (no duplicate 203.0.113.77)
    indicators = d1["extracted_indicators"]
    ip_vals = [i["normalized_value"] for i in indicators if i["indicator_type"] == "IP_ADDRESS"]
    assert ip_vals.count("203.0.113.77") == 1
    dom_vals = {i["normalized_value"] for i in indicators if i["indicator_type"] == "DOMAIN"}
    assert "binary-c2.example.org" in dom_vals
    assert "beacon.infra-test.org" in dom_vals
    url_vals = {i["normalized_value"] for i in indicators if i["indicator_type"] == "URL"}
    assert "https://binary-c2.example.org/beacon" in url_vals


def test_apk_security_rejections_size_traversal_signature_and_cleanup(
    client, monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr(get_settings(), "apk_storage_dir", str(tmp_path / "apk_store"))
    _, token = _register_and_login(
        client, "APK Security QA", "apk_sec@example.com", "Password123"
    )
    headers = {"Authorization": f"Bearer {token}"}
    case_id = client.post(
        "/api/investigations",
        json={
            "case_title": "APK Security Guards Case",
            "case_description": "Reject bad extensions, signatures, oversized files, and traversal.",
            "case_reference": "APK-SEC-01",
            "investigation_purpose": "Authorized upload security validation",
        },
        headers=headers,
    ).json()["id"]

    # 1. Invalid extension
    bad_ext = client.post(
        f"/api/investigations/{case_id}/apk-analysis",
        files={"file": ("payload.exe", b"MZ\x90\x00not-an-apk", "application/octet-stream")},
        headers=headers,
    )
    assert bad_ext.status_code == 400
    assert bad_ext.json()["error"]["code"] == "INVALID_FILE_TYPE"

    # 2. Invalid signature (fake .apk)
    bad_sig = client.post(
        f"/api/investigations/{case_id}/apk-analysis",
        files={"file": ("fake.apk", b"NOT_A_ZIP_HEADER_12345", "application/octet-stream")},
        headers=headers,
    )
    assert bad_sig.status_code == 400
    assert bad_sig.json()["error"]["code"] == "INVALID_APK_SIGNATURE"

    # 3. Malformed APK (ZIP without AndroidManifest.xml)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", b"missing manifest")
    malformed = client.post(
        f"/api/investigations/{case_id}/apk-analysis",
        files={"file": ("no_manifest.apk", buf.getvalue(), "application/octet-stream")},
        headers=headers,
    )
    assert malformed.status_code == 400
    assert malformed.json()["error"]["code"] == "MALFORMED_APK"

    # 4. Path traversal entry inside ZIP archive
    trav_buf = io.BytesIO()
    with zipfile.ZipFile(trav_buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest package='x'/>")
        zf.writestr("../../outside.sh", b"echo pwned")
    traversal = client.post(
        f"/api/investigations/{case_id}/apk-analysis",
        files={"file": ("traversal.apk", trav_buf.getvalue(), "application/octet-stream")},
        headers=headers,
    )
    assert traversal.status_code == 400
    assert traversal.json()["error"]["code"] == "UNSAFE_APK_ARCHIVE"

    # 5. Oversized APK upload
    monkeypatch.setattr(get_settings(), "apk_max_file_size_bytes", 1500)
    oversized = client.post(
        f"/api/investigations/{case_id}/apk-analysis",
        files={"file": ("big.apk", _build_synthetic_apk(), "application/octet-stream")},
        headers=headers,
    )
    assert oversized.status_code == 413
    assert oversized.json()["error"]["code"] == "FILE_TOO_LARGE"


def test_apk_evidence_ledger_correlation_graph_rbac_and_cross_case(
    client, db_session, monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr(get_settings(), "apk_storage_dir", str(tmp_path / "apk_store"))
    admin = _create_admin(db_session)
    admin_token = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "AdminPass12345"},
    ).json()["access_token"]

    _, owner_token = _register_and_login(
        client, "APK Owner", "apk_owner@example.com", "Password123"
    )
    _, outsider_token = _register_and_login(
        client, "APK Outsider", "apk_outsider@example.com", "Password123"
    )
    viewer, viewer_token = _register_and_login(
        client, "APK Viewer", "apk_viewer@example.com", "Password123"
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
            "case_title": "APK Evidence & Pivot Case A",
            "case_description": "Verify Evidence Ledger, Correlation, Graph & RBAC integration.",
            "case_reference": "APK-EVID-A",
            "investigation_purpose": "Authorized APK evidence preservation check",
        },
        headers=owner_headers,
    ).json()["id"]
    case_b = client.post(
        "/api/investigations",
        json={
            "case_title": "APK Isolated Case B",
            "case_description": "Cross-investigation isolation check.",
            "case_reference": "APK-EVID-B",
            "investigation_purpose": "Authorized cross-case check",
        },
        headers=owner_headers,
    ).json()["id"]

    client.post(
        f"/api/investigations/{case_a}/members",
        json={"user_id": viewer["id"], "permission": "VIEWER"},
        headers=owner_headers,
    )

    apk_bytes = _build_synthetic_apk(binary_manifest=False)

    # VIEWER & Outsider cannot upload APK
    assert (
        client.post(
            f"/api/investigations/{case_a}/apk-analysis",
            files={"file": ("sample.apk", apk_bytes, "application/octet-stream")},
            headers=viewer_headers,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/investigations/{case_a}/apk-analysis",
            files={"file": ("sample.apk", apk_bytes, "application/octet-stream")},
            headers=outsider_headers,
        ).status_code
        == 403
    )

    upload = client.post(
        f"/api/investigations/{case_a}/apk-analysis",
        files={"file": ("sample.apk", apk_bytes, "application/octet-stream")},
        headers=owner_headers,
    )
    assert upload.status_code == 201, upload.text
    analysis = upload.json()
    analysis_id = analysis["id"]

    # Cross-investigation access check: Case B cannot fetch Case A's analysis
    assert (
        client.get(
            f"/api/investigations/{case_b}/apk-analysis/{analysis_id}",
            headers=owner_headers,
        ).status_code
        == 404
    )

    # VIEWER can read analyses and indicators, but cannot save to Evidence Ledger
    assert (
        client.get(
            f"/api/investigations/{case_a}/apk-analysis",
            headers=viewer_headers,
        ).status_code
        == 200
    )
    ind_list = client.get(
        f"/api/investigations/{case_a}/apk-analysis/{analysis_id}/indicators?indicator_type=DOMAIN",
        headers=viewer_headers,
    )
    assert ind_list.status_code == 200
    domain_ind = next(
        i for i in ind_list.json()["items"] if i["normalized_value"] == "telemetry.example.net"
    )
    url_list = client.get(
        f"/api/investigations/{case_a}/apk-analysis/{analysis_id}/indicators?indicator_type=URL",
        headers=viewer_headers,
    ).json()["items"]
    url_ind = next(
        i
        for i in url_list
        if i["normalized_value"].startswith("https://telemetry.example.net")
    )

    assert (
        client.post(
            f"/api/investigations/{case_a}/apk-analysis/{analysis_id}/evidence",
            json={"target": "METADATA"},
            headers=viewer_headers,
        ).status_code
        == 403
    )

    # Owner saves APK metadata, extracted DOMAIN, and extracted URL to Evidence Ledger
    ev_meta = client.post(
        f"/api/investigations/{case_a}/apk-analysis/{analysis_id}/evidence",
        json={"target": "METADATA"},
        headers=owner_headers,
    )
    assert ev_meta.status_code == 201, ev_meta.text
    assert ev_meta.json()["source_name"] == "APK_STATIC_ANALYSIS"

    # Duplicate save blocked with 409
    assert (
        client.post(
            f"/api/investigations/{case_a}/apk-analysis/{analysis_id}/evidence",
            json={"target": "METADATA"},
            headers=owner_headers,
        ).status_code
        == 409
    )

    ev_dom = client.post(
        f"/api/investigations/{case_a}/apk-analysis/{analysis_id}/evidence",
        json={"target": "INDICATOR", "indicator_id": domain_ind["id"]},
        headers=owner_headers,
    )
    assert ev_dom.status_code == 201, ev_dom.text
    assert ev_dom.json()["source_name"] == "APK_STATIC_ANALYSIS"

    ev_url = client.post(
        f"/api/investigations/{case_a}/apk-analysis/{analysis_id}/evidence",
        json={"target": "INDICATOR", "indicator_id": url_ind["id"]},
        headers=owner_headers,
    )
    assert ev_url.status_code == 201, ev_url.text

    # Evidence Ledger hash chain remains INTACT
    verify_resp = client.post(
        f"/api/investigations/{case_a}/evidence/verify",
        headers=owner_headers,
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verification_status"] == "INTACT"

    # Phase 7 Correlation + Phase 8 Graph work directly over APK-derived EvidenceRecord items
    corr_run = client.post(
        f"/api/investigations/{case_a}/correlations/run",
        headers=owner_headers,
    )
    assert corr_run.status_code == 200, corr_run.text
    assert corr_run.json()["relationships_found"] >= 1

    graph_resp = client.get(
        f"/api/investigations/{case_a}/graph",
        headers=viewer_headers,
    )
    assert graph_resp.status_code == 200
    assert any(
        e["edge_type"] == "URL_DOMAIN_LINK" for e in graph_resp.json()["edges"]
    )

    # Audit trail records APK analysis
    actions = set(db_session.scalars(select(AuditLog.action)).all())
    assert "ANALYZE_APK" in actions
    assert "CREATE_EVIDENCE" in actions

    # Unauthenticated request returns 401
    client.cookies.clear()
    assert (
        client.get(f"/api/investigations/{case_a}/apk-analysis").status_code == 401
    )
