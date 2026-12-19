from typing import Any, Dict, List


def build_rule_explanation(
    *,
    rule_id: str,
    source_indicator: str,
    target_indicator: str,
    matching_attributes: Dict[str, Any],
) -> tuple[str, str]:
    """Generate transparent human-readable explanation and explicit limitations."""
    if rule_id == "RULE_SHARED_IP":
        shared_ips = ", ".join(matching_attributes.get("shared_ips", []))
        explanation = (
            f"Infrastructure overlap detected: '{source_indicator}' and '{target_indicator}' "
            f"both reference public IP address(es) [{shared_ips}] across preserved OSINT records."
        )
        limitations = (
            "Shared IP infrastructure does not prove common ownership, organizational control, "
            "or coordinated threat activity; shared hosting and CDNs routinely co-locate unrelated domains."
        )
        return explanation, limitations

    if rule_id == "RULE_DNS_MATCH":
        matched_ns = matching_attributes.get("matched_ns", [])
        matched_mx = matching_attributes.get("matched_mx", [])
        matched_txt = matching_attributes.get("matched_txt", [])
        parts: List[str] = []
        if matched_ns:
            parts.append(f"NS ({', '.join(matched_ns)})")
        if matched_mx:
            parts.append(f"MX ({', '.join(matched_mx)})")
        if matched_txt:
            parts.append(f"TXT ({', '.join(matched_txt)})")
        detail_str = "; ".join(parts) or "DNS records"
        explanation = (
            f"DNS infrastructure overlap: '{source_indicator}' and '{target_indicator}' "
            f"share matching DNS record values: {detail_str}."
        )
        limitations = (
            "DNS record overlap often reflects third-party DNS or email service providers "
            "and must not be treated as sole proof of shared ownership or attribution."
        )
        return explanation, limitations

    if rule_id == "RULE_CERT_OVERLAP":
        matched_serials = matching_attributes.get("matched_serial_numbers", [])
        matched_names = matching_attributes.get("overlapping_san_names", [])
        matched_issuers = matching_attributes.get("matched_issuers", [])
        detail_parts = []
        if matched_serials:
            detail_parts.append(f"serial numbers ({', '.join(matched_serials)})")
        if matched_names:
            detail_parts.append(f"SAN/common names ({', '.join(matched_names)})")
        if matched_issuers and not detail_parts:
            detail_parts.append(f"certificate issuer ({', '.join(matched_issuers)})")
        explanation = (
            f"Certificate Transparency overlap: '{source_indicator}' and '{target_indicator}' "
            f"share public TLS certificate attributes: {'; '.join(detail_parts)}."
        )
        limitations = (
            "Certificate overlap alone does not prove common ownership or malicious intent; "
            "CDNs and automated CAs frequently issue multi-tenant or similar certificates."
        )
        return explanation, limitations

    if rule_id == "RULE_URL_DOMAIN_LINK":
        hostname = matching_attributes.get("normalized_hostname", target_indicator)
        explanation = (
            f"URL-to-host relationship: URL '{source_indicator}' normalizes to hostname "
            f"'{hostname}', matching investigation indicator '{target_indicator}'."
        )
        limitations = (
            "Linking a URL to its host domain reflects syntactic URL structure only; "
            "it does not verify domain registration ownership or content safety."
        )
        return explanation, limitations

    if rule_id == "RULE_FILE_HASH_MATCH":
        digest = matching_attributes.get("matched_hash", source_indicator)
        explanation = (
            f"Exact cryptographic digest match: multiple evidence records reference identical "
            f"file hash '{digest}' without executing or downloading files."
        )
        limitations = (
            "An identical hash across sources indicates the same binary/payload identifier, "
            "not attribution to a specific actor or campaign."
        )
        return explanation, limitations

    return (
        f"Technical overlap observed between '{source_indicator}' and '{target_indicator}'.",
        "Technical indicator correlation reflects evidence overlap only, never proof of identity or guilt.",
    )
