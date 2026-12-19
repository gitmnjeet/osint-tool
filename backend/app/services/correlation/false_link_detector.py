import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from app.services.correlation.correlation_rules import (
    CandidateRelationship,
    ExtractedEvidenceFeatures,
)
from app.services.correlation.source_reliability import evaluate_record_freshness

CDN_AND_SHARED_HOSTING_KEYWORDS = (
    "cloudflare",
    "akamai",
    "fastly",
    "cloudfront",
    "amazonaws",
    "azureedge",
    "googleusercontent",
    "incapsula",
    "imperva",
    "sucuri",
    "vercel",
    "netlify",
    "heroku",
    "wixdns",
    "shopify",
)

# Well-known public Cloudflare / CDN IP ranges or prefixes for quick heuristic detection
SHARED_CDN_IP_PREFIXES = (
    "104.16.",
    "104.17.",
    "104.18.",
    "104.19.",
    "104.21.",
    "172.67.",
    "172.64.",
    "13.32.",
    "13.33.",
    "151.101.",
    "185.199.",
)

PUBLIC_DNS_OR_MAIL_PROVIDERS = (
    "cloudflare.com",
    "dns.google",
    "one.one.one.one",
    "awsdns",
    "domaincontrol.com",
    "registrar-servers.com",
    "google.com",
    "googlemail.com",
    "outlook.com",
    "yahoodns.net",
    "zoho.com",
    "protonmail.ch",
)

GENERIC_CA_KEYWORDS = (
    "let's encrypt",
    "lets encrypt",
    "digicert",
    "sectigo",
    "zerossl",
    "google trust services",
    "cloudflare",
    "globalsign",
    "amazon rsa",
)

STALE_EVIDENCE_DAYS = 90
CONFLICTING_TIMESTAMP_DAYS = 30


@dataclass
class DetectedWarning:
    """Structured false-link or data-quality warning (never deletes relationships)."""

    warning_key: str
    warning_type: str
    severity: str  # HIGH, MEDIUM, LOW
    reason: str
    affected_evidence_ids: List[int]
    recommended_review: str
    relationship_key: Optional[str] = None


def _make_warning_key(
    warning_type: str,
    evidence_ids: List[int],
    relationship_key: Optional[str] = None,
) -> str:
    ids_str = ",".join(str(eid) for eid in sorted(set(evidence_ids)))
    raw = f"{warning_type}|{relationship_key or 'CASE'}|{ids_str}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def detect_evidence_warnings(
    features: List[ExtractedEvidenceFeatures],
    *,
    now_utc: Optional[datetime] = None,
) -> List[DetectedWarning]:
    """Inspect individual evidence records for staleness, missing refs, duplicates, or low quality."""
    warnings: List[DetectedWarning] = []
    reference_now = now_utc or datetime.now(timezone.utc)
    stale_cutoff = reference_now - timedelta(days=STALE_EVIDENCE_DAYS)

    seen_payloads: Dict[str, List[int]] = {}

    for feat in features:
        rec = feat.record
        collected = _as_utc(rec.collected_at_utc)

        if not feat.source_reference.strip():
            warnings.append(
                DetectedWarning(
                    warning_key=_make_warning_key("MISSING_SOURCE_REFERENCE", [rec.id]),
                    warning_type="MISSING_SOURCE_REFERENCE",
                    severity="HIGH",
                    reason=f"Evidence #{rec.id} ({feat.source_name}) is missing a verifiable source_reference.",
                    affected_evidence_ids=[rec.id],
                    recommended_review="Confirm original source URL or re-collect from an approved passive connector.",
                )
            )

        fresh_info = evaluate_record_freshness(
            rec.evidence_type, collected, now_utc=reference_now
        )
        if fresh_info["is_stale"]:
            age_days = fresh_info["age_days"]
            max_days = fresh_info["aging_max_days"]
            warnings.append(
                DetectedWarning(
                    warning_key=_make_warning_key("STALE_EVIDENCE", [rec.id]),
                    warning_type="STALE_EVIDENCE",
                    severity="MEDIUM",
                    reason=(
                        f"Evidence #{rec.id} ({feat.indicator}) was collected {age_days} days ago "
                        f"(older than {max_days}-day {rec.evidence_type} freshness policy); "
                        "retained for history, requires re-verification."
                    ),
                    affected_evidence_ids=[rec.id],
                    recommended_review="Re-run passive OSINT lookup to verify current infrastructure state.",
                )
            )

        outer = rec.normalized_data if isinstance(rec.normalized_data, dict) else {}
        inner = outer.get("data") if isinstance(outer.get("data"), dict) else {}
        if (
            feat.lookup_status
            in {"NO_MATCH", "UNAVAILABLE", "ERROR", "RATE_LIMITED", "TIMEOUT", "INVALID_RESPONSE"}
            or not inner
        ):
            warnings.append(
                DetectedWarning(
                    warning_key=_make_warning_key("LOW_QUALITY_SOURCE", [rec.id]),
                    warning_type="LOW_QUALITY_SOURCE",
                    severity="MEDIUM",
                    reason=(
                        f"Evidence #{rec.id} from '{feat.source_name}' has lookup_status '{feat.lookup_status}' "
                        "or empty structured data, providing limited corroborative value."
                    ),
                    affected_evidence_ids=[rec.id],
                    recommended_review="Treat this record as non-corroborative until active positive records are collected.",
                )
            )

        sig_payload = json.dumps(
            {
                "source": feat.source_name,
                "indicator": feat.indicator,
                "data": inner,
            },
            sort_keys=True,
        )
        seen_payloads.setdefault(sig_payload, []).append(rec.id)

    for _sig, ids in seen_payloads.items():
        if len(ids) > 1:
            warnings.append(
                DetectedWarning(
                    warning_key=_make_warning_key("DUPLICATE_EVIDENCE", ids),
                    warning_type="DUPLICATE_EVIDENCE",
                    severity="LOW",
                    reason=(
                        f"Evidence records {ids} contain duplicate source/indicator payloads "
                        "and do not represent independent corroboration."
                    ),
                    affected_evidence_ids=sorted(ids),
                    recommended_review="Count duplicate records as a single supporting source during analysis.",
                )
            )

    return warnings


def detect_relationship_warnings(
    candidate: CandidateRelationship,
    features_by_id: Dict[int, ExtractedEvidenceFeatures],
) -> List[DetectedWarning]:
    """Detect misleading/coincidental links for a candidate relationship without deleting it."""
    warnings: List[DetectedWarning] = []
    involved_ids = sorted(set(candidate.source_evidence_ids + candidate.target_evidence_ids))
    involved_feats = [features_by_id[eid] for eid in involved_ids if eid in features_by_id]

    # 1. Shared hosting / CDN detection
    if candidate.rule_id == "RULE_SHARED_IP":
        shared_ips = candidate.matching_attributes.get("shared_ips", [])
        text_pool = " ".join(
            blob
            for feat in involved_feats
            for blob in [
                *feat.infra_text_blobs,
                *feat.ns_records,
                *feat.cert_issuers,
            ]
        ).lower()
        ip_cdn_hit = any(
            ip.startswith(SHARED_CDN_IP_PREFIXES) for ip in shared_ips
        )
        keyword_cdn_hit = any(kw in text_pool for kw in CDN_AND_SHARED_HOSTING_KEYWORDS)
        if ip_cdn_hit or keyword_cdn_hit:
            warnings.append(
                DetectedWarning(
                    warning_key=_make_warning_key(
                        "SHARED_HOSTING_OR_CDN", involved_ids, candidate.relationship_key
                    ),
                    warning_type="SHARED_HOSTING_OR_CDN",
                    severity="HIGH",
                    reason=(
                        f"Shared IP(s) {shared_ips} match known CDN or shared hosting infrastructure. "
                        "Unrelated domains frequently share CDN edge IPs."
                    ),
                    affected_evidence_ids=involved_ids,
                    recommended_review=(
                        "Do not treat CDN or shared-hosting IP overlap as proof of common ownership; "
                        "look for independent origin or application-level indicators."
                    ),
                    relationship_key=candidate.relationship_key,
                )
            )

    # 2. Common public DNS / MX provider overlap
    if candidate.rule_id == "RULE_DNS_MATCH":
        dns_vals = [
            *(candidate.matching_attributes.get("matched_ns") or []),
            *(candidate.matching_attributes.get("matched_mx") or []),
        ]
        if any(
            any(provider in val.lower() for provider in PUBLIC_DNS_OR_MAIL_PROVIDERS)
            for val in dns_vals
        ):
            warnings.append(
                DetectedWarning(
                    warning_key=_make_warning_key(
                        "PUBLIC_DNS_PROVIDER", involved_ids, candidate.relationship_key
                    ),
                    warning_type="PUBLIC_DNS_PROVIDER",
                    severity="HIGH",
                    reason=(
                        "Matched NS/MX records belong to a widespread public DNS or email hosting provider. "
                        "Provider overlap is common across unrelated organizations."
                    ),
                    affected_evidence_ids=involved_ids,
                    recommended_review="Verify whether custom vanity nameservers or unique TXT tokens also match.",
                    relationship_key=candidate.relationship_key,
                )
            )

    # 3. Generic CA overlap without matching serial or SAN names
    if candidate.rule_id == "RULE_CERT_OVERLAP":
        matched_issuers = candidate.matching_attributes.get("matched_issuers") or []
        has_specific_cert_overlap = bool(
            candidate.matching_attributes.get("matched_serial_numbers")
            or candidate.matching_attributes.get("overlapping_san_names")
        )
        if matched_issuers and not has_specific_cert_overlap:
            if any(
                any(ca in iss.lower() for ca in GENERIC_CA_KEYWORDS)
                for iss in matched_issuers
            ):
                warnings.append(
                    DetectedWarning(
                        warning_key=_make_warning_key(
                            "GENERIC_CA_OVERLAP", involved_ids, candidate.relationship_key
                        ),
                        warning_type="GENERIC_CA_OVERLAP",
                        severity="HIGH",
                        reason=(
                            "Domains only share a widely used public Certificate Authority issuer "
                            "without matching certificate serial numbers or SAN hostnames."
                        ),
                        affected_evidence_ids=involved_ids,
                        recommended_review=(
                            "Dismiss as coincidental unless shared SANs or identical certificate serials exist."
                        ),
                        relationship_key=candidate.relationship_key,
                    )
                )

    # 4. Conflicting / widely separated collection timestamps
    if len(involved_feats) >= 2:
        timestamps = [_as_utc(f.record.collected_at_utc) for f in involved_feats]
        span = max(timestamps) - min(timestamps)
        if span > timedelta(days=CONFLICTING_TIMESTAMP_DAYS):
            warnings.append(
                DetectedWarning(
                    warning_key=_make_warning_key(
                        "CONFLICTING_TIMESTAMPS", involved_ids, candidate.relationship_key
                    ),
                    warning_type="CONFLICTING_TIMESTAMPS",
                    severity="MEDIUM",
                    reason=(
                        f"Supporting evidence records were collected {span.days} days apart; "
                        "dynamic infrastructure may have rotated between collections."
                    ),
                    affected_evidence_ids=involved_ids,
                    recommended_review="Refresh stale records so all evidence reflects a comparable timeframe.",
                    relationship_key=candidate.relationship_key,
                )
            )

    # 5. Missing source reference or low-quality source on involved records
    if any(not f.source_reference.strip() for f in involved_feats):
        warnings.append(
            DetectedWarning(
                warning_key=_make_warning_key(
                    "MISSING_SOURCE_REFERENCE", involved_ids, candidate.relationship_key
                ),
                warning_type="MISSING_SOURCE_REFERENCE",
                severity="HIGH",
                reason="One or more supporting evidence records lack a valid source_reference.",
                affected_evidence_ids=involved_ids,
                recommended_review="Inspect evidence provenance before relying on this link.",
                relationship_key=candidate.relationship_key,
            )
        )

    # 6. Weak single-field match
    distinct_sources = {f.source_name for f in involved_feats}
    attr_values_count = sum(
        len(v) if isinstance(v, list) else 1
        for v in candidate.matching_attributes.values()
    )
    if (
        candidate.rule_strength != "strong"
        and len(distinct_sources) <= 1
        and attr_values_count <= 1
    ):
        warnings.append(
            DetectedWarning(
                warning_key=_make_warning_key(
                    "WEAK_SINGLE_FIELD_MATCH", involved_ids, candidate.relationship_key
                ),
                warning_type="WEAK_SINGLE_FIELD_MATCH",
                severity="LOW",
                reason=(
                    "Relationship relies on a single matching field from a single OSINT source."
                ),
                affected_evidence_ids=involved_ids,
                recommended_review="Corroborate with at least one additional independent OSINT source.",
                relationship_key=candidate.relationship_key,
            )
        )

    return warnings
