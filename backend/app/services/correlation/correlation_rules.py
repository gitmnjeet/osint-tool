import hashlib
from dataclasses import dataclass, field
from itertools import combinations
from typing import Any, Dict, List, Set
from urllib.parse import urlsplit

from app.models.evidence import EvidenceRecord
from app.services.correlation.correlation_explanations import build_rule_explanation
from app.services.evidence_hash import normalize_utc_timestamp

SUPPORTED_CORRELATION_TYPES = {"IP_ADDRESS", "DOMAIN", "URL", "FILE_HASH"}


@dataclass
class ExtractedEvidenceFeatures:
    """Technical attributes normalized from an EvidenceRecord for correlation."""

    record: EvidenceRecord
    indicator: str
    evidence_type: str
    source_name: str
    source_reference: str
    collected_at_iso: str
    lookup_status: str
    ips: Set[str] = field(default_factory=set)
    ns_records: Set[str] = field(default_factory=set)
    mx_records: Set[str] = field(default_factory=set)
    txt_records: Set[str] = field(default_factory=set)
    cert_serials: Set[str] = field(default_factory=set)
    cert_names: Set[str] = field(default_factory=set)
    cert_issuers: Set[str] = field(default_factory=set)
    url_hostname: str = ""
    file_hashes: Set[str] = field(default_factory=set)
    infra_text_blobs: List[str] = field(default_factory=list)


@dataclass
class CandidateRelationship:
    """Rule output prior to confidence scoring and persistence."""

    relationship_key: str
    rule_id: str
    rule_name: str
    source_evidence_ids: List[int]
    target_evidence_ids: List[int]
    source_indicator: str
    target_indicator: str
    matching_attributes: Dict[str, Any]
    source_references: List[str]
    collection_timestamps: List[str]
    explanation: str
    limitations: str
    rule_strength: str  # "strong" or "moderate"


def _make_relationship_key(
    rule_id: str,
    evidence_ids: List[int],
    ind_a: str,
    ind_b: str,
    ordered: bool = False,
) -> str:
    pair = f"{ind_a}|{ind_b}" if ordered else "|".join(sorted([ind_a, ind_b]))
    ids_str = ",".join(str(eid) for eid in sorted(set(evidence_ids)))
    raw = f"{rule_id}|{ids_str}|{pair}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def extract_features(record: EvidenceRecord) -> ExtractedEvidenceFeatures:
    """Extract only technical infrastructure/indicator fields; never personal identity data."""
    outer = record.normalized_data if isinstance(record.normalized_data, dict) else {}
    lookup_status = str(
        getattr(record, "lookup_status", None) or outer.get("lookup_status") or "UNKNOWN"
    ).upper()
    inner = outer.get("data") if isinstance(outer.get("data"), dict) else outer

    indicator = record.original_indicator.strip().lower()
    if record.evidence_type == "URL":
        indicator = record.original_indicator.strip()

    feat = ExtractedEvidenceFeatures(
        record=record,
        indicator=indicator,
        evidence_type=record.evidence_type,
        source_name=record.source_name.lower(),
        source_reference=record.source_reference or "",
        collected_at_iso=normalize_utc_timestamp(record.collected_at_utc),
        lookup_status=lookup_status,
    )

    if getattr(record, "record_category", "OBSERVATION") == "FAILED_LOOKUP" or lookup_status in {
        "ERROR",
        "RATE_LIMITED",
        "UNAVAILABLE",
        "TIMEOUT",
        "INVALID_RESPONSE",
    }:
        # Failed lookups never contribute technical indicators, relationships, or confidence
        return feat

    if record.evidence_type == "IP_ADDRESS":
        feat.ips.add(record.original_indicator.strip().lower())

    if record.evidence_type == "URL":
        parsed = urlsplit(record.original_indicator.strip())
        if parsed.hostname:
            feat.url_hostname = parsed.hostname.rstrip(".").lower()

    if record.evidence_type == "FILE_HASH":
        feat.file_hashes.add(record.original_indicator.strip().lower())

    # Extract DNS records
    dns_records = inner.get("records") if isinstance(inner.get("records"), dict) else None
    if dns_records:
        for ip_val in dns_records.get("A") or []:
            feat.ips.add(str(ip_val).strip().lower())
        for ip_val in dns_records.get("AAAA") or []:
            feat.ips.add(str(ip_val).strip().lower())
        for ns_val in dns_records.get("NS") or []:
            feat.ns_records.add(str(ns_val).strip().rstrip(".").lower())
        for mx_val in dns_records.get("MX") or []:
            if isinstance(mx_val, dict) and mx_val.get("exchange"):
                feat.mx_records.add(str(mx_val["exchange"]).strip().rstrip(".").lower())
            elif isinstance(mx_val, str):
                feat.mx_records.add(mx_val.strip().rstrip(".").lower())
        for txt_val in dns_records.get("TXT") or []:
            clean_txt = str(txt_val).strip()
            if clean_txt:
                feat.txt_records.add(clean_txt)

    # Shodan / AbuseIPDB / RDAP infrastructure hints
    if inner.get("ip"):
        feat.ips.add(str(inner["ip"]).strip().lower())
    for ns_val in inner.get("nameservers") or []:
        feat.ns_records.add(str(ns_val).strip().rstrip(".").lower())
    for host in inner.get("hostnames") or []:
        feat.infra_text_blobs.append(str(host).lower())
    for key in ("registrar", "isp", "domain", "handle", "usage_type"):
        if inner.get(key):
            feat.infra_text_blobs.append(str(inner[key]).lower())

    # Certificate Transparency (crt.sh)
    for name in inner.get("unique_names") or []:
        clean = str(name).strip().lower()
        if clean:
            feat.cert_names.add(clean)
    for cert in inner.get("certificates") or []:
        if not isinstance(cert, dict):
            continue
        if cert.get("serial_number"):
            feat.cert_serials.add(str(cert["serial_number"]).strip().lower())
        if cert.get("common_name"):
            feat.cert_names.add(str(cert["common_name"]).strip().lower())
        if cert.get("issuer_name"):
            feat.cert_issuers.add(str(cert["issuer_name"]).strip())

    # URLhaus / ThreatFox hash & IOC extraction
    for hash_key in ("sha256_hash", "md5_hash", "sha1_hash"):
        if inner.get(hash_key):
            feat.file_hashes.add(str(inner[hash_key]).strip().lower())

    return feat


def evaluate_correlation_rules(
    features: List[ExtractedEvidenceFeatures],
) -> List[CandidateRelationship]:
    """Run all explainable correlation rules across investigation technical evidence."""
    candidates: List[CandidateRelationship] = []

    # Group evidence by indicator for clean pairwise evaluation
    by_indicator: Dict[str, List[ExtractedEvidenceFeatures]] = {}
    for feat in features:
        by_indicator.setdefault(feat.indicator, []).append(feat)

    # Rule D: URL <-> Domain / IP normalized hostname relationship
    url_feats = [f for f in features if f.evidence_type == "URL" and f.url_hostname]
    host_feats = [f for f in features if f.evidence_type in {"DOMAIN", "IP_ADDRESS"}]
    for u_feat in url_feats:
        matching_hosts = [h for h in host_feats if h.indicator == u_feat.url_hostname]
        if matching_hosts:
            src_ids = [u_feat.record.id]
            tgt_ids = sorted({h.record.id for h in matching_hosts})
            all_feats = [u_feat, *matching_hosts]
            attrs = {
                "normalized_hostname": u_feat.url_hostname,
                "url_indicator": u_feat.indicator,
                "host_indicator": u_feat.url_hostname,
            }
            explanation, limitations = build_rule_explanation(
                rule_id="RULE_URL_DOMAIN_LINK",
                source_indicator=u_feat.indicator,
                target_indicator=u_feat.url_hostname,
                matching_attributes=attrs,
            )
            candidates.append(
                CandidateRelationship(
                    relationship_key=_make_relationship_key(
                        "RULE_URL_DOMAIN_LINK",
                        src_ids + tgt_ids,
                        u_feat.indicator,
                        u_feat.url_hostname,
                        ordered=True,
                    ),
                    rule_id="RULE_URL_DOMAIN_LINK",
                    rule_name="URL & Host Domain Relationship",
                    source_evidence_ids=src_ids,
                    target_evidence_ids=tgt_ids,
                    source_indicator=u_feat.indicator,
                    target_indicator=u_feat.url_hostname,
                    matching_attributes=attrs,
                    source_references=sorted({f.source_reference for f in all_feats if f.source_reference}),
                    collection_timestamps=sorted({f.collected_at_iso for f in all_feats}),
                    explanation=explanation,
                    limitations=limitations,
                    rule_strength="strong",
                )
            )

    # Rule E: Exact File Hash matches across distinct evidence records
    hash_groups: Dict[str, List[ExtractedEvidenceFeatures]] = {}
    for feat in features:
        for digest in feat.file_hashes:
            if len(digest) == 64 or feat.evidence_type == "FILE_HASH":
                hash_groups.setdefault(digest, []).append(feat)

    for digest, group in hash_groups.items():
        if len(group) < 2:
            continue
        sorted_group = sorted(group, key=lambda item: item.record.id)
        for left, right in combinations(sorted_group, 2):
            attrs = {
                "matched_hash": digest,
                "sources": sorted({left.source_name, right.source_name}),
            }
            explanation, limitations = build_rule_explanation(
                rule_id="RULE_FILE_HASH_MATCH",
                source_indicator=left.indicator,
                target_indicator=right.indicator,
                matching_attributes=attrs,
            )
            candidates.append(
                CandidateRelationship(
                    relationship_key=_make_relationship_key(
                        "RULE_FILE_HASH_MATCH",
                        [left.record.id, right.record.id],
                        left.indicator,
                        right.indicator,
                    ),
                    rule_id="RULE_FILE_HASH_MATCH",
                    rule_name="Exact File Hash Match",
                    source_evidence_ids=[left.record.id],
                    target_evidence_ids=[right.record.id],
                    source_indicator=left.indicator,
                    target_indicator=right.indicator,
                    matching_attributes=attrs,
                    source_references=sorted(
                        {r for r in (left.source_reference, right.source_reference) if r}
                    ),
                    collection_timestamps=sorted(
                        {left.collected_at_iso, right.collected_at_iso}
                    ),
                    explanation=explanation,
                    limitations=limitations,
                    rule_strength="strong",
                )
            )

    # Pairwise indicator comparisons for Rules A, B, C
    indicators = sorted(by_indicator.keys())
    for ind_a, ind_b in combinations(indicators, 2):
        group_a = by_indicator[ind_a]
        group_b = by_indicator[ind_b]

        ips_a = {ip for f in group_a for ip in f.ips}
        ips_b = {ip for f in group_b for ip in f.ips}
        shared_ips = sorted(ips_a & ips_b)

        # Rule A: Shared IP Infrastructure
        if shared_ips:
            rel_a = [f for f in group_a if f.ips & set(shared_ips)]
            rel_b = [f for f in group_b if f.ips & set(shared_ips)]
            src_ids = sorted({f.record.id for f in rel_a})
            tgt_ids = sorted({f.record.id for f in rel_b})
            all_feats = rel_a + rel_b
            attrs = {"shared_ips": shared_ips}
            explanation, limitations = build_rule_explanation(
                rule_id="RULE_SHARED_IP",
                source_indicator=ind_a,
                target_indicator=ind_b,
                matching_attributes=attrs,
            )
            candidates.append(
                CandidateRelationship(
                    relationship_key=_make_relationship_key(
                        "RULE_SHARED_IP", src_ids + tgt_ids, ind_a, ind_b
                    ),
                    rule_id="RULE_SHARED_IP",
                    rule_name="Shared IP Infrastructure",
                    source_evidence_ids=src_ids,
                    target_evidence_ids=tgt_ids,
                    source_indicator=ind_a,
                    target_indicator=ind_b,
                    matching_attributes=attrs,
                    source_references=sorted(
                        {f.source_reference for f in all_feats if f.source_reference}
                    ),
                    collection_timestamps=sorted({f.collected_at_iso for f in all_feats}),
                    explanation=explanation,
                    limitations=limitations,
                    rule_strength="moderate",
                )
            )

        # Rule B: DNS Relationship (NS, MX, non-empty TXT)
        ns_a = {v for f in group_a for v in f.ns_records}
        ns_b = {v for f in group_b for v in f.ns_records}
        mx_a = {v for f in group_a for v in f.mx_records}
        mx_b = {v for f in group_b for v in f.mx_records}
        txt_a = {v for f in group_a for v in f.txt_records}
        txt_b = {v for f in group_b for v in f.txt_records}

        matched_ns = sorted(ns_a & ns_b)
        matched_mx = sorted(mx_a & mx_b)
        matched_txt = sorted(txt_a & txt_b)
        if matched_ns or matched_mx or matched_txt:
            rel_a = [
                f
                for f in group_a
                if (f.ns_records & set(matched_ns))
                or (f.mx_records & set(matched_mx))
                or (f.txt_records & set(matched_txt))
            ]
            rel_b = [
                f
                for f in group_b
                if (f.ns_records & set(matched_ns))
                or (f.mx_records & set(matched_mx))
                or (f.txt_records & set(matched_txt))
            ]
            src_ids = sorted({f.record.id for f in rel_a})
            tgt_ids = sorted({f.record.id for f in rel_b})
            all_feats = rel_a + rel_b
            attrs = {}
            if matched_ns:
                attrs["matched_ns"] = matched_ns
            if matched_mx:
                attrs["matched_mx"] = matched_mx
            if matched_txt:
                attrs["matched_txt"] = matched_txt
            explanation, limitations = build_rule_explanation(
                rule_id="RULE_DNS_MATCH",
                source_indicator=ind_a,
                target_indicator=ind_b,
                matching_attributes=attrs,
            )
            match_types_count = int(bool(matched_ns)) + int(bool(matched_mx)) + int(bool(matched_txt))
            candidates.append(
                CandidateRelationship(
                    relationship_key=_make_relationship_key(
                        "RULE_DNS_MATCH", src_ids + tgt_ids, ind_a, ind_b
                    ),
                    rule_id="RULE_DNS_MATCH",
                    rule_name="DNS Infrastructure Relationship",
                    source_evidence_ids=src_ids,
                    target_evidence_ids=tgt_ids,
                    source_indicator=ind_a,
                    target_indicator=ind_b,
                    matching_attributes=attrs,
                    source_references=sorted(
                        {f.source_reference for f in all_feats if f.source_reference}
                    ),
                    collection_timestamps=sorted({f.collected_at_iso for f in all_feats}),
                    explanation=explanation,
                    limitations=limitations,
                    rule_strength="strong" if match_types_count >= 2 else "moderate",
                )
            )

        # Rule C: Certificate Transparency Overlap
        ser_a = {v for f in group_a for v in f.cert_serials}
        ser_b = {v for f in group_b for v in f.cert_serials}
        nam_a = {v for f in group_a for v in f.cert_names}
        nam_b = {v for f in group_b for v in f.cert_names}
        iss_a = {v for f in group_a for v in f.cert_issuers}
        iss_b = {v for f in group_b for v in f.cert_issuers}

        matched_serials = sorted(ser_a & ser_b)
        matched_names = sorted(nam_a & nam_b)
        matched_issuers = sorted(iss_a & iss_b)

        # Connect on serial/SAN overlap, or issuer overlap (which false-link detector flags)
        if matched_serials or matched_names or matched_issuers:
            rel_a = [
                f
                for f in group_a
                if (f.cert_serials & set(matched_serials))
                or (f.cert_names & set(matched_names))
                or (f.cert_issuers & set(matched_issuers))
            ]
            rel_b = [
                f
                for f in group_b
                if (f.cert_serials & set(matched_serials))
                or (f.cert_names & set(matched_names))
                or (f.cert_issuers & set(matched_issuers))
            ]
            src_ids = sorted({f.record.id for f in rel_a})
            tgt_ids = sorted({f.record.id for f in rel_b})
            all_feats = rel_a + rel_b
            attrs: Dict[str, Any] = {}
            if matched_serials:
                attrs["matched_serial_numbers"] = matched_serials
            if matched_names:
                attrs["overlapping_san_names"] = matched_names
            if matched_issuers:
                attrs["matched_issuers"] = matched_issuers
            explanation, limitations = build_rule_explanation(
                rule_id="RULE_CERT_OVERLAP",
                source_indicator=ind_a,
                target_indicator=ind_b,
                matching_attributes=attrs,
            )
            candidates.append(
                CandidateRelationship(
                    relationship_key=_make_relationship_key(
                        "RULE_CERT_OVERLAP", src_ids + tgt_ids, ind_a, ind_b
                    ),
                    rule_id="RULE_CERT_OVERLAP",
                    rule_name="Certificate Transparency Relationship",
                    source_evidence_ids=src_ids,
                    target_evidence_ids=tgt_ids,
                    source_indicator=ind_a,
                    target_indicator=ind_b,
                    matching_attributes=attrs,
                    source_references=sorted(
                        {f.source_reference for f in all_feats if f.source_reference}
                    ),
                    collection_timestamps=sorted({f.collected_at_iso for f in all_feats}),
                    explanation=explanation,
                    limitations=limitations,
                    rule_strength="strong" if (matched_serials or matched_names) else "moderate",
                )
            )

    return candidates
