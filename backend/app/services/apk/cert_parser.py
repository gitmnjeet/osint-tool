import zipfile
from typing import Any, Dict, List

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs7

MAX_CERT_ENTRY_BYTES = 2 * 1024 * 1024


def extract_signing_certificates(zf: zipfile.ZipFile) -> List[Dict[str, Any]]:
    """Safely extract X.509 signing certificate metadata from META-INF PKCS#7 blocks."""
    certificates_out: List[Dict[str, Any]] = []
    seen_fingerprints: set[str] = set()

    for info in zf.infolist():
        upper_name = info.filename.upper()
        if not upper_name.startswith("META-INF/"):
            continue
        if not upper_name.endswith((".RSA", ".DSA", ".EC")):
            continue
        if info.file_size <= 0 or info.file_size > MAX_CERT_ENTRY_BYTES:
            continue

        raw_block = zf.read(info.filename)
        certs: List[x509.Certificate] = []
        try:
            certs = pkcs7.load_der_pkcs7_certificates(raw_block)
        except Exception:
            try:
                certs = [x509.load_der_x509_certificate(raw_block)]
            except Exception:
                certs = []

        for cert in certs:
            sha256_fp = cert.fingerprint(hashes.SHA256()).hex()
            if sha256_fp in seen_fingerprints:
                continue
            seen_fingerprints.add(sha256_fp)

            sha1_fp = cert.fingerprint(hashes.SHA1()).hex()
            certificates_out.append(
                {
                    "entry_name": info.filename,
                    "subject": cert.subject.rfc4514_string(),
                    "issuer": cert.issuer.rfc4514_string(),
                    "serial_number": format(cert.serial_number, "x"),
                    "sha256_fingerprint": sha256_fp,
                    "sha1_fingerprint": sha1_fp,
                    "not_valid_before_utc": cert.not_valid_before_utc.isoformat(),
                    "not_valid_after_utc": cert.not_valid_after_utc.isoformat(),
                    "signature_algorithm": (
                        cert.signature_algorithm_oid._name
                        if hasattr(cert.signature_algorithm_oid, "_name")
                        else str(cert.signature_algorithm_oid.dotted_string)
                    ),
                }
            )

    return certificates_out
