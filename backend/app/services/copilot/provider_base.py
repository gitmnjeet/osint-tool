from dataclasses import dataclass, field
from typing import List, Optional

import httpx

from app.config import get_settings
from app.services.copilot.context_builder import InvestigationCopilotContext
from app.services.copilot.prompt_templates import build_copilot_prompts


@dataclass
class ProviderOutput:
    """Normalized output from either an external AI provider or deterministic rule-based mode."""

    text: str
    mode: str  # RULE_BASED | AI_PROVIDER | INSUFFICIENT_DATA | FALLBACK
    provider_name: str
    citations: List[dict] = field(default_factory=list)
    uncertainty_notes: List[str] = field(default_factory=list)
    provider_error: Optional[str] = None


class BaseCopilotProvider:
    """Abstract interface for provider-independent Copilot generation."""

    def generate(
        self,
        question: str,
        context: InvestigationCopilotContext,
    ) -> ProviderOutput:
        raise NotImplementedError


class RuleBasedCopilotProvider(BaseCopilotProvider):
    """Deterministic, zero-API-key explainable assistant grounded directly in DB records."""

    def generate(
        self,
        question: str,
        context: InvestigationCopilotContext,
        *,
        mode_override: Optional[str] = None,
        provider_error: Optional[str] = None,
    ) -> ProviderOutput:
        q = (question or "").strip().lower()
        citations: List[dict] = []
        uncertainty: List[str] = [
            "Rule-based explanation mode synthesizes saved case records only; technical overlaps do not prove common ownership or personal identity."
        ]

        has_any_records = bool(
            context.evidence_records
            or context.correlations
            or context.apk_analyses
            or context.identifiers
        )
        if not has_any_records:
            return ProviderOutput(
                text=(
                    f"Available records in investigation {context.case_reference} are currently insufficient "
                    "to answer analytical findings questions: 0 Evidence Ledger records, 0 Correlations, "
                    "and 0 APK static analyses have been saved yet. Ledger integrity status is "
                    f"{context.overall_integrity_status}. Add validated identifiers, run passive OSINT lookups, "
                    "or upload an authorized APK to populate traceable evidence."
                ),
                mode="INSUFFICIENT_DATA" if not mode_override else mode_override,
                provider_name="RuleBasedExplainer",
                citations=[],
                uncertainty_notes=uncertainty,
                provider_error=provider_error,
            )

        def _cite(rec_type: str, rec_id: int, label: str) -> None:
            key = (rec_type, rec_id)
            if not any((c["record_type"], c["record_id"]) == key for c in citations):
                citations.append(
                    {"record_type": rec_type, "record_id": rec_id, "label": label}
                )

        parts: List[str] = []

        is_full_summary = "investigation summary" in q or q.startswith("draft ") or q.startswith(
            "summarize the current investigation"
        )

        def _append_executive_summary() -> None:
            parts.append(
                f"AI-Assisted Investigation Summary for **{context.case_reference} — {context.case_title}** "
                f"(Purpose: {context.investigation_purpose}):"
            )
            parts.append(
                f"- **Verified Records**: {len(context.evidence_records)} Evidence Ledger record(s) with integrity status **{context.overall_integrity_status}**."
            )
            parts.append(
                f"- **Matching Indicators**: {len(context.correlations)} Correlation relationship(s) and {len(context.warnings)} warning(s)."
            )
            parts.append(
                f"- **Unverified / Technical Leads**: {len(context.identifiers)} saved identifier(s), {context.osint_results_count} OSINT result(s), and {len(context.apk_analyses)} static APK analysis record(s)."
            )
            for ev in context.evidence_records[:5]:
                _cite("EVIDENCE", ev["evidence_id"], f"Evidence #{ev['evidence_id']} ({ev['source_name']})")
            for rel in context.correlations[:5]:
                _cite("CORRELATION", rel["correlation_id"], f"Correlation #{rel['correlation_id']} ({rel['confidence']})")
            for apk in context.apk_analyses[:3]:
                _cite("APK", apk["apk_analysis_id"], f"APK #{apk['apk_analysis_id']}")

        if is_full_summary:
            _append_executive_summary()

        # Intent 1: Evidence Ledger Integrity
        elif any(
            k in q for k in ("integrity", "hash", "chain", "tamper", "ledger")
        ):
            parts.append(
                f"Evidence Ledger Integrity ({context.case_reference}): Current status is "
                f"**{context.overall_integrity_status}**. {context.chain_summary}"
            )
            if context.latest_verification_at_utc:
                parts.append(
                    f"Latest verification checkpoint recorded at {context.latest_verification_at_utc}."
                )
            else:
                parts.append(
                    "No manual verification checkpoint record has been saved yet; status reflects live evaluation."
                )
            for ev in context.evidence_records[:6]:
                _cite("EVIDENCE", ev["evidence_id"], f"Evidence #{ev['evidence_id']} ({ev['source_name']})")
            uncertainty.append(
                "Internal SHA-256 hash chaining detects post-save edits or deletions, but requires an external trusted checkpoint to guarantee full database authenticity."
            )

        # Intent 2: False-link warnings
        elif any(k in q for k in ("warning", "false", "cdn", "hosting", "stale")):
            if not context.warnings:
                parts.append(
                    f"No false-link or data-quality warnings are currently flagged across "
                    f"{len(context.correlations)} correlation(s) in {context.case_reference}."
                )
            else:
                parts.append(
                    f"Detected {len(context.warnings)} false-link / quality warning(s) requiring analyst review:"
                )
                for w in context.warnings[:8]:
                    parts.append(
                        f"- Warning #{w['warning_id']} [{w['severity']} / {w['warning_type']}]: "
                        f"{w['reason']} Recommended review: {w['recommended_review']}"
                    )
                    _cite("WARNING", w["warning_id"], f"Warning #{w['warning_id']} ({w['warning_type']})")
                    for eid in w.get("affected_evidence_ids", [])[:3]:
                        if eid in context.valid_evidence_ids:
                            _cite("EVIDENCE", eid, f"Evidence #{eid}")
            uncertainty.append(
                "Flagged relationships are preserved intentionally and should be corroborated rather than silently discarded."
            )

        # Intent 3: APK permissions / static analysis
        elif any(k in q for k in ("apk", "permission", "android", "manifest", "package")):
            if not context.apk_analyses:
                parts.append(
                    f"No static APK analyses are saved in investigation {context.case_reference}, "
                    "so permission findings cannot be reported."
                )
            else:
                for apk in context.apk_analyses[:5]:
                    _cite("APK", apk["apk_analysis_id"], f"APK #{apk['apk_analysis_id']} ({apk['package_name']})")
                    high_perms = [
                        p for p in apk["permissions_summary"] if p["severity"] == "HIGH"
                    ]
                    parts.append(
                        f"APK #{apk['apk_analysis_id']} (`{apk['package_name']}`, version `{apk['version_name'] or 'N/A'}`, "
                        f"SHA-256 `{apk['sha256_hash'][:16]}...`) declares {len(apk['permissions_summary'])} permission finding(s) "
                        f"({len(high_perms)} HIGH attention) and {apk['extracted_indicators_count']} extracted static indicator(s)."
                    )
                    for hp in high_perms[:4]:
                        parts.append(
                            f"- `{hp['permission']}` ({hp['category']}): {hp['rationale']}"
                        )
            uncertainty.append(
                "Static APK permission declarations show requested capabilities only and do not verify runtime execution or malicious intent."
            )

        # Intent 4: Missing evidence / incomplete analysis
        elif any(k in q for k in ("missing", "incomplete", "gap", "next", "need")):
            gaps: List[str] = []
            if not context.evidence_records:
                gaps.append("No Evidence Ledger records preserved yet.")
            if len(context.evidence_records) >= 2 and not context.correlations:
                gaps.append("Correlation analysis has not been run over saved technical evidence.")
            if not context.latest_verification_at_utc and context.evidence_records:
                gaps.append("No formal integrity verification checkpoint has been recorded.")
            if context.osint_results_count == 0 and context.identifiers:
                gaps.append("Identifiers exist, but no passive OSINT lookups are saved to the case.")
            unreviewed = [c for c in context.correlations if c["review_status"] == "PENDING_REVIEW"]
            if unreviewed:
                gaps.append(
                    f"{len(unreviewed)} correlation relationship(s) remain in PENDING_REVIEW status."
                )
                for c in unreviewed[:4]:
                    _cite("CORRELATION", c["correlation_id"], f"Correlation #{c['correlation_id']} ({c['rule_id']})")
            if not gaps:
                parts.append(
                    f"Core pipelines in {context.case_reference} are populated ({len(context.evidence_records)} evidence record(s), "
                    f"{len(context.correlations)} correlation(s), integrity: {context.overall_integrity_status})."
                )
            else:
                parts.append("Identified analysis gaps / pending verification items:")
                for g in gaps:
                    parts.append(f"- {g}")
            for ev in context.evidence_records[:4]:
                _cite("EVIDENCE", ev["evidence_id"], f"Evidence #{ev['evidence_id']}")

        # Intent 5: Connection / Confidence explanation
        elif any(k in q for k in ("connect", "why", "confidence", "relationship", "correlat")):
            if not context.correlations:
                parts.append(
                    f"No correlation relationships exist yet in {context.case_reference}. "
                    "At least 2 eligible technical evidence records (IP, Domain, URL, File Hash) are required to run correlation."
                )
            else:
                parts.append(
                    f"Found {len(context.correlations)} rule-based correlation relationship(s) in {context.case_reference}:"
                )
                for rel in context.correlations[:6]:
                    _cite(
                        "CORRELATION",
                        rel["correlation_id"],
                        f"Correlation #{rel['correlation_id']} ({rel['confidence']})",
                    )
                    ev_refs = sorted(
                        set(rel["source_evidence_ids"] + rel["target_evidence_ids"])
                    )
                    for eid in ev_refs:
                        if eid in context.valid_evidence_ids:
                            _cite("EVIDENCE", eid, f"Evidence #{eid}")
                    ev_tag = ", ".join(f"Evidence #{eid}" for eid in ev_refs)
                    parts.append(
                        f"- Correlation #{rel['correlation_id']} [{rel['confidence']} SUPPORT] via `{rel['rule_name']}`: "
                        f"`{rel['source_indicator']}` <-> `{rel['target_indicator']}` backed by {ev_tag}. "
                        f"{rel['explanation']}"
                    )
            uncertainty.append(
                "Confidence categories reflect technical corroboration across saved sources only; shared CDN/hosting or public CAs can create coincidental overlap."
            )

        # Default Intent: Executive Summary / General Question
        else:
            _append_executive_summary()

        return ProviderOutput(
            text="\n".join(parts),
            mode=mode_override or "RULE_BASED",
            provider_name="RuleBasedExplainer",
            citations=citations,
            uncertainty_notes=uncertainty,
            provider_error=provider_error,
        )


def _post_ai_json(
    url: str,
    headers: dict,
    body: dict,
    timeout: float,
) -> dict:
    """Send an authenticated JSON request to the configured external AI provider."""
    with httpx.Client(timeout=timeout) as client:
        resp = client.post(url, headers=headers, json=body)
        resp.raise_for_status()
        return resp.json()


class ExternalHttpCopilotProvider(BaseCopilotProvider):
    """Calls a configured OpenAI, OpenAI-compatible, or Gemini backend API safely with timeout."""

    def generate(
        self,
        question: str,
        context: InvestigationCopilotContext,
    ) -> ProviderOutput:
        settings = get_settings()
        provider = settings.ai_provider.strip().lower()
        api_key = settings.ai_api_key.strip()
        model = settings.ai_model.strip() or "gpt-4o-mini"
        timeout = max(2.0, float(settings.ai_timeout_seconds))

        if not api_key or provider in {"", "none"}:
            return RuleBasedCopilotProvider().generate(question, context)

        system_prompt, user_prompt = build_copilot_prompts(question, context)

        try:
            if provider == "gemini":
                base = (
                    settings.ai_base_url.strip().rstrip("/")
                    or "https://generativelanguage.googleapis.com/v1beta"
                )
                url = f"{base}/models/{model}:generateContent"
                headers = {
                    "Content-Type": "application/json",
                    "x-goog-api-key": api_key,
                }
                body = {
                    "system_instruction": {"parts": [{"text": system_prompt}]},
                    "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                    "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900},
                }
                data = _post_ai_json(url, headers, body, timeout)
                text = (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                    .strip()
                )
            else:
                base = (
                    settings.ai_base_url.strip().rstrip("/")
                    or "https://api.openai.com/v1"
                )
                url = f"{base}/chat/completions"
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {api_key}",
                }
                body = {
                    "model": model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": 0.2,
                    "max_tokens": 900,
                }
                data = _post_ai_json(url, headers, body, timeout)
                text = (
                    data.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                    .strip()
                )

            if not text:
                raise ValueError("AI provider returned an empty response.")

            return ProviderOutput(
                text=text,
                mode="AI_PROVIDER",
                provider_name=f"{provider}:{model}",
                uncertainty_notes=[
                    "AI-assisted explanation generated from scoped case data; verify cited Evidence and Correlation records before drawing conclusions."
                ],
            )
        except Exception:
            # Never leak API keys/request headers in exception details; transparently fall back
            fallback = RuleBasedCopilotProvider().generate(
                question,
                context,
                mode_override="FALLBACK",
                provider_error=(
                    "Configured external AI provider timed out or was unavailable; "
                    "generated deterministic rule-based explanation from saved records instead."
                ),
            )
            fallback.uncertainty_notes.insert(
                0,
                "External AI provider unavailable or timed out — showing transparent rule-based fallback.",
            )
            return fallback
