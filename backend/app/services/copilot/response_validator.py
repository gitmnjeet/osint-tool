import re
from typing import List

from app.config import get_settings
from app.services.copilot.context_builder import InvestigationCopilotContext
from app.services.copilot.provider_base import ProviderOutput, RuleBasedCopilotProvider

CITATION_PATTERNS = {
    "EVIDENCE": re.compile(r"\bEvidence\s*#\s*(\d+)\b", re.IGNORECASE),
    "CORRELATION": re.compile(r"\bCorrelation\s*#\s*(\d+)\b", re.IGNORECASE),
    "APK": re.compile(r"\bAPK\s*#\s*(\d+)\b", re.IGNORECASE),
    "WARNING": re.compile(r"\bWarning\s*#\s*(\d+)\b", re.IGNORECASE),
}

UNSAFE_ATTRIBUTION_PATTERNS = (
    re.compile(r"\bproves?\s+(?:guilt|criminal|ownership)\b", re.IGNORECASE),
    re.compile(r"\breal[- ]world identity\s+(?:is|belongs to)\b", re.IGNORECASE),
    re.compile(r"\bdefinitely\s+(?:owned|operated|controlled)\s+by\b", re.IGNORECASE),
)


def validate_copilot_output(
    question: str,
    output: ProviderOutput,
    context: InvestigationCopilotContext,
) -> ProviderOutput:
    """Reject fabricated citations, secret leakage, or unsupported identity/guilt claims."""
    settings = get_settings()
    text = output.text or ""

    # 1. Secret leak guard
    secret_values = [
        v for v in (settings.ai_api_key.strip(), settings.secret_key.strip()) if len(v) >= 6
    ]
    for sec in secret_values:
        if sec in text:
            return RuleBasedCopilotProvider().generate(
                question,
                context,
                mode_override="FALLBACK",
                provider_error="AI provider output failed secret-redaction check.",
            )

    # 2. Reject AI_PROVIDER outputs that make attribution/guilt claims
    if output.mode == "AI_PROVIDER":
        for pat in UNSAFE_ATTRIBUTION_PATTERNS:
            if pat.search(text):
                fallback = RuleBasedCopilotProvider().generate(
                    question,
                    context,
                    mode_override="FALLBACK",
                    provider_error="External AI response violated attribution/evidence-only guardrails.",
                )
                fallback.uncertainty_notes.insert(
                    0,
                    "External AI output was rejected for unsupported attribution claims; showing rule-based analysis.",
                )
                return fallback

    # 3. Validate cited record IDs belong to THIS investigation
    valid_map = {
        "EVIDENCE": context.valid_evidence_ids,
        "CORRELATION": context.valid_correlation_ids,
        "APK": context.valid_apk_ids,
        "WARNING": context.valid_warning_ids,
    }
    validated_citations: List[dict] = []
    seen_keys: set[tuple[str, int]] = set()
    fabricated_found = False

    for rec_type, pat in CITATION_PATTERNS.items():
        for match in pat.findall(text):
            rec_id = int(match)
            if rec_id not in valid_map[rec_type]:
                fabricated_found = True
            else:
                key = (rec_type, rec_id)
                if key not in seen_keys:
                    seen_keys.add(key)
                    validated_citations.append(
                        {"record_type": rec_type, "record_id": rec_id, "label": f"{rec_type.title()} #{rec_id}"}
                    )

    if fabricated_found and output.mode == "AI_PROVIDER":
        fallback = RuleBasedCopilotProvider().generate(
            question,
            context,
            mode_override="FALLBACK",
            provider_error="External AI output referenced non-existent or out-of-scope record IDs and was rejected.",
        )
        fallback.uncertainty_notes.insert(
            0,
            "Fabricated or cross-investigation citations were blocked; showing verified rule-based citations.",
        )
        return fallback

    # Keep validated structured citations from rule-based mode merged cleanly
    for c in output.citations:
        c_type = c.get("record_type")
        c_id = int(c.get("record_id", -1))
        if c_type in valid_map and c_id in valid_map[c_type]:
            key = (c_type, c_id)
            if key not in seen_keys:
                seen_keys.add(key)
                validated_citations.append(c)

    output.citations = validated_citations
    return output
