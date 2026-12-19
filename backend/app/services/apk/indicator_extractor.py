import re
import zipfile
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from app.models.enums import IdentifierType, ValidationStatus
from app.services.apk.axml_parser import ParsedManifestMetadata
from app.services.identifier_normalizer import validate_and_normalize_identifier

URL_REGEX = re.compile(r"https?://[^\s\"'<>()\[\]{}]+", re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_REGEX = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)
PRINTABLE_ASCII_REGEX = re.compile(rb"[A-Za-z0-9:/._?=&%+\-#@~]{6,512}")

NOISE_DOMAINS = {
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "xmlpull.org",
    "purl.org",
    "apache.org",
    "www.apache.org",
    "localhost",
}

MAX_DEX_SCAN_BYTES = 16 * 1024 * 1024  # Cap static DEX string scan budget safely
MAX_EXTRACTED_INDICATORS = 250


@dataclass
class ExtractedIndicatorCandidate:
    indicator_type: str
    original_value: str
    normalized_value: str
    validation_status: str
    source_location: str
    context_note: Optional[str] = None


def _try_add_candidate(
    dedup_map: Dict[Tuple[str, str], ExtractedIndicatorCandidate],
    raw_value: str,
    forced_type: IdentifierType,
    source_location: str,
    context_note: Optional[str] = None,
) -> None:
    if len(dedup_map) >= MAX_EXTRACTED_INDICATORS:
        return
    clean = (raw_value or "").strip().rstrip(".,;:")
    if not clean:
        return

    result = validate_and_normalize_identifier(clean, forced_type)
    if result.validation_status == ValidationStatus.INVALID:
        return

    if forced_type == IdentifierType.DOMAIN:
        if result.normalized_value in NOISE_DOMAINS:
            return
        # Avoid mistaking Android class/permission package names like com.example.app or android.permission.internet
        last_label = result.normalized_value.rsplit(".", 1)[-1]
        if result.normalized_value.startswith(("android.", "androidx.", "java.", "javax.", "kotlin.")):
            return
        if len(last_label) > 12:
            return

    if forced_type == IdentifierType.URL:
        host = str((result.metadata or {}).get("hostname") or "").lower()
        if host in NOISE_DOMAINS:
            return

    key = (forced_type.value, result.normalized_value)
    if key not in dedup_map:
        dedup_map[key] = ExtractedIndicatorCandidate(
            indicator_type=forced_type.value,
            original_value=clean[:2048],
            normalized_value=result.normalized_value[:2048],
            validation_status=result.validation_status.value,
            source_location=source_location,
            context_note=context_note,
        )


def _scan_text_block(
    dedup_map: Dict[Tuple[str, str], ExtractedIndicatorCandidate],
    text: str,
    source_location: str,
    package_name: Optional[str] = None,
) -> None:
    if not text or len(dedup_map) >= MAX_EXTRACTED_INDICATORS:
        return

    pkg_lower = (package_name or "").lower()

    for match in URL_REGEX.findall(text):
        _try_add_candidate(
            dedup_map,
            match,
            IdentifierType.URL,
            source_location,
            "HTTP(S) URL literal extracted via static string inspection (not contacted).",
        )
        # Also extract normalized host domain when applicable
        url_res = validate_and_normalize_identifier(match, IdentifierType.URL)
        host = str((url_res.metadata or {}).get("hostname") or "").lower()
        if host:
            # Distinguish IP host vs domain host
            if IPV4_REGEX.fullmatch(host):
                _try_add_candidate(
                    dedup_map,
                    host,
                    IdentifierType.IP_ADDRESS,
                    source_location,
                    f"Host IP literal extracted from URL in {source_location}.",
                )
            else:
                _try_add_candidate(
                    dedup_map,
                    host,
                    IdentifierType.DOMAIN,
                    source_location,
                    f"Host domain extracted from URL in {source_location}.",
                )

    for ip_match in IPV4_REGEX.findall(text):
        # Skip version strings prefixed with v or obvious build numbers by checking validator
        _try_add_candidate(
            dedup_map,
            ip_match,
            IdentifierType.IP_ADDRESS,
            source_location,
            f"IPv4 literal extracted statically from {source_location}.",
        )

    for dom_match in DOMAIN_REGEX.findall(text):
        dom_lower = dom_match.lower()
        if pkg_lower and (dom_lower == pkg_lower or dom_lower.startswith(f"{pkg_lower}.")):
            continue
        _try_add_candidate(
            dedup_map,
            dom_match,
            IdentifierType.DOMAIN,
            source_location,
            f"Domain candidate extracted statically from {source_location}.",
        )


def extract_static_apk_indicators(
    *,
    zf: zipfile.ZipFile,
    manifest: ParsedManifestMetadata,
    sha256_hash: str,
    signing_certs: List[Dict[str, str]],
) -> List[ExtractedIndicatorCandidate]:
    """Extract, normalize, and deduplicate static technical indicators without external calls."""
    dedup_map: Dict[Tuple[str, str], ExtractedIndicatorCandidate] = {}

    # 1. Primary APK SHA-256 hash indicator
    _try_add_candidate(
        dedup_map,
        sha256_hash,
        IdentifierType.FILE_HASH,
        "APKFile",
        "Deterministic SHA-256 digest of the uploaded APK archive.",
    )

    # 2. Signing certificate fingerprints (stored as FILE_HASH SHA-256 for safe lookup/correlation)
    for cert in signing_certs:
        fp = cert.get("sha256_fingerprint")
        if fp:
            _try_add_candidate(
                dedup_map,
                fp,
                IdentifierType.FILE_HASH,
                "SigningCertificate",
                f"X.509 signing certificate SHA-256 fingerprint ({cert.get('entry_name', 'META-INF')}).",
            )
        subject = cert.get("subject", "")
        if subject:
            _scan_text_block(
                dedup_map, subject, "SigningCertificate", manifest.package_name
            )

    # 3. Manifest strings & meta-data values
    for text_val in manifest.raw_strings:
        _scan_text_block(dedup_map, text_val, "AndroidManifest.xml", manifest.package_name)
    meta_dict = manifest.manifest_metadata.get("meta_data") or {}
    for k, v in meta_dict.items():
        _scan_text_block(
            dedup_map, f"{k} {v}", "AndroidManifest.xml", manifest.package_name
        )

    # 4. Bounded in-memory scan of printable strings inside classes*.dex / res/xml / assets strings
    dex_budget = MAX_DEX_SCAN_BYTES
    for info in zf.infolist():
        if dex_budget <= 0 or len(dedup_map) >= MAX_EXTRACTED_INDICATORS:
            break
        lower = info.filename.lower()
        is_dex = lower.startswith("classes") and lower.endswith(".dex")
        is_config = lower.startswith(("res/xml/", "assets/")) and lower.endswith(
            (".xml", ".json", ".txt", ".properties")
        )
        if not (is_dex or is_config):
            continue
        if info.file_size <= 0 or info.file_size > dex_budget:
            continue
        dex_budget -= info.file_size
        raw_bytes = zf.read(info.filename)
        location_label = "DEXStrings" if is_dex else f"ArchiveResource:{info.filename}"
        for raw_token in PRINTABLE_ASCII_REGEX.findall(raw_bytes):
            if len(dedup_map) >= MAX_EXTRACTED_INDICATORS:
                break
            token = raw_token.decode("ascii", errors="ignore")
            if "http" in token.lower() or "." in token:
                _scan_text_block(dedup_map, token, location_label, manifest.package_name)

    return list(dedup_map.values())
