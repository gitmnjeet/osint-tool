from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from app.models.enums import FreshnessStatus, SourceReliabilityCategory


@dataclass(frozen=True)
class SourceProfile:
    """Configurable technical source reliability descriptor."""

    source_key: str
    underlying_provider: str
    display_name: str
    reliability_category: SourceReliabilityCategory
    is_primary_source: bool
    reliability_weight: float
    description: str


@dataclass(frozen=True)
class FreshnessPolicy:
    """Configurable observation freshness thresholds in days by evidence type."""

    evidence_type: str
    fresh_max_days: int
    aging_max_days: int


DEFAULT_SOURCE_CATALOG: Dict[str, SourceProfile] = {
    "dns": SourceProfile(
        source_key="dns",
        underlying_provider="dns",
        display_name="DNS Resolver",
        reliability_category=SourceReliabilityCategory.PRIMARY_TECHNICAL_OBSERVATION,
        is_primary_source=True,
        reliability_weight=1.0,
        description="Direct passive DNS record resolution (A, AAAA, MX, NS, TXT).",
    ),
    "dns_lookup": SourceProfile(
        source_key="dns_lookup",
        underlying_provider="dns",
        display_name="DNS Resolver",
        reliability_category=SourceReliabilityCategory.PRIMARY_TECHNICAL_OBSERVATION,
        is_primary_source=True,
        reliability_weight=1.0,
        description="Direct passive DNS record resolution.",
    ),
    "rdap": SourceProfile(
        source_key="rdap",
        underlying_provider="rdap",
        display_name="RDAP Public Registry",
        reliability_category=SourceReliabilityCategory.VERIFIED_PUBLIC_REGISTRY,
        is_primary_source=True,
        reliability_weight=0.95,
        description="Authoritative regional/domain registration data access protocol.",
    ),
    "crtsh": SourceProfile(
        source_key="crtsh",
        underlying_provider="crtsh",
        display_name="crt.sh Certificate Transparency",
        reliability_category=SourceReliabilityCategory.PRIMARY_TECHNICAL_OBSERVATION,
        is_primary_source=True,
        reliability_weight=0.95,
        description="Public X.509 Certificate Transparency logs.",
    ),
    "apk_static_analysis": SourceProfile(
        source_key="apk_static_analysis",
        underlying_provider="apk_static_analysis",
        display_name="APK Static Analysis",
        reliability_category=SourceReliabilityCategory.STATIC_ARTIFACT_METADATA,
        is_primary_source=True,
        reliability_weight=0.95,
        description="Locally hashed and statically parsed Android package manifest/certificates.",
    ),
    "shodan_internetdb": SourceProfile(
        source_key="shodan_internetdb",
        underlying_provider="shodan",
        display_name="Shodan InternetDB",
        reliability_category=SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE,
        is_primary_source=False,
        reliability_weight=0.75,
        description="Third-party passive internet port/CPE/vulnerability index.",
    ),
    "shodan": SourceProfile(
        source_key="shodan",
        underlying_provider="shodan",
        display_name="Shodan",
        reliability_category=SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE,
        is_primary_source=False,
        reliability_weight=0.75,
        description="Third-party passive internet host index.",
    ),
    "urlhaus": SourceProfile(
        source_key="urlhaus",
        underlying_provider="urlhaus",
        display_name="abuse.ch URLhaus",
        reliability_category=SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE,
        is_primary_source=False,
        reliability_weight=0.80,
        description="Third-party malware URL indicator feed.",
    ),
    "threatfox": SourceProfile(
        source_key="threatfox",
        underlying_provider="threatfox",
        display_name="abuse.ch ThreatFox",
        reliability_category=SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE,
        is_primary_source=False,
        reliability_weight=0.80,
        description="Third-party IOC threat intelligence repository.",
    ),
    "abuseipdb": SourceProfile(
        source_key="abuseipdb",
        underlying_provider="abuseipdb",
        display_name="AbuseIPDB",
        reliability_category=SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE,
        is_primary_source=False,
        reliability_weight=0.70,
        description="Third-party crowdsourced IP abuse report feed.",
    ),
    "virustotal": SourceProfile(
        source_key="virustotal",
        underlying_provider="virustotal",
        display_name="VirusTotal",
        reliability_category=SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE,
        is_primary_source=False,
        reliability_weight=0.80,
        description="Third-party multi-engine file/domain/IP intelligence.",
    ),
    "virustotal_v3": SourceProfile(
        source_key="virustotal_v3",
        underlying_provider="virustotal",
        display_name="VirusTotal",
        reliability_category=SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE,
        is_primary_source=False,
        reliability_weight=0.80,
        description="Third-party multi-engine file/domain/IP intelligence.",
    ),
    "github": SourceProfile(
        source_key="github",
        underlying_provider="github",
        display_name="GitHub Public Search",
        reliability_category=SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE,
        is_primary_source=False,
        reliability_weight=0.65,
        description="Public repository reference search (requires context review).",
    ),
}

DEFAULT_FRESHNESS_POLICIES: Dict[str, FreshnessPolicy] = {
    "IP_ADDRESS": FreshnessPolicy("IP_ADDRESS", fresh_max_days=14, aging_max_days=45),
    "URL": FreshnessPolicy("URL", fresh_max_days=14, aging_max_days=60),
    "DOMAIN": FreshnessPolicy("DOMAIN", fresh_max_days=30, aging_max_days=90),
    "FILE_HASH": FreshnessPolicy("FILE_HASH", fresh_max_days=180, aging_max_days=365),
    "DEFAULT": FreshnessPolicy("DEFAULT", fresh_max_days=30, aging_max_days=90),
}


def get_source_profile(
    source_name: str,
    catalog: Optional[Dict[str, SourceProfile]] = None,
) -> SourceProfile:
    """Resolve configurable reliability metadata and underlying provider for a source."""
    active_catalog = catalog or DEFAULT_SOURCE_CATALOG
    key = (source_name or "").strip().lower()
    if key in active_catalog:
        return active_catalog[key]
    # Normalize common version/module suffixes like "<provider>_v2" or "<provider>_lookup"
    for suffix in ("_lookup", "_api", "_v1", "_v2", "_v3", "_module"):
        if key.endswith(suffix):
            stripped = key[: -len(suffix)]
            if stripped in active_catalog:
                return active_catalog[stripped]
    return SourceProfile(
        source_key=key or "unknown",
        underlying_provider=key or "unknown",
        display_name=source_name or "Unknown Source",
        reliability_category=SourceReliabilityCategory.UNCLASSIFIED,
        is_primary_source=False,
        reliability_weight=0.5,
        description="Custom or unclassified source; verify provenance before relying on output.",
    )


def evaluate_record_freshness(
    evidence_type: str,
    collected_at_utc: Optional[datetime],
    *,
    now_utc: Optional[datetime] = None,
    policies: Optional[Dict[str, FreshnessPolicy]] = None,
) -> Dict[str, Any]:
    """Evaluate observation age against configurable freshness policies without deleting stale records."""
    if collected_at_utc is None:
        return {
            "freshness_status": FreshnessStatus.UNKNOWN.value,
            "age_days": None,
            "fresh_max_days": None,
            "aging_max_days": None,
            "is_stale": False,
        }

    ref_now = now_utc or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    collected = collected_at_utc
    if collected.tzinfo is None:
        collected = collected.replace(tzinfo=timezone.utc)
    else:
        collected = collected.astimezone(timezone.utc)

    age_days = max(0, (ref_now - collected).days)
    active_policies = policies or DEFAULT_FRESHNESS_POLICIES
    policy = active_policies.get((evidence_type or "").upper()) or active_policies["DEFAULT"]

    if age_days <= policy.fresh_max_days:
        status = FreshnessStatus.FRESH.value
    elif age_days <= policy.aging_max_days:
        status = FreshnessStatus.AGING.value
    else:
        status = FreshnessStatus.STALE.value

    return {
        "freshness_status": status,
        "age_days": age_days,
        "fresh_max_days": policy.fresh_max_days,
        "aging_max_days": policy.aging_max_days,
        "is_stale": status == FreshnessStatus.STALE.value,
    }


def evaluate_sources_and_freshness(
    involved_feats: Iterable[Any],
    *,
    now_utc: Optional[datetime] = None,
    catalog: Optional[Dict[str, SourceProfile]] = None,
    policies: Optional[Dict[str, FreshnessPolicy]] = None,
) -> Dict[str, Any]:
    """Summarize source reliability, underlying-provider corroboration, and freshness across evidence."""
    feats = list(involved_feats)
    if not feats:
        return {
            "corroboration_count": 0,
            "underlying_providers": [],
            "raw_source_names": [],
            "has_duplicate_provider_only": False,
            "has_primary_source": False,
            "source_reliability_category": SourceReliabilityCategory.UNCLASSIFIED.value,
            "freshness_status": FreshnessStatus.UNKNOWN.value,
            "max_age_days": None,
            "stale_evidence_ids": [],
            "source_details": [],
            "freshness_details": [],
        }

    raw_source_names = sorted({f.source_name for f in feats if f.source_name})
    positive_providers = set()
    all_providers = set()
    categories = set()
    has_primary = False
    freshness_statuses: List[str] = []
    max_age_days = 0
    stale_evidence_ids: List[int] = []
    source_details: List[Dict[str, Any]] = []
    freshness_details: List[Dict[str, Any]] = []

    for feat in feats:
        rec = feat.record
        profile = get_source_profile(feat.source_name, catalog=catalog)
        all_providers.add(profile.underlying_provider)
        categories.add(profile.reliability_category)
        if profile.is_primary_source:
            has_primary = True

        outer = rec.normalized_data if isinstance(rec.normalized_data, dict) else {}
        inner = outer.get("data") if isinstance(outer.get("data"), dict) else {}
        is_positive = (
            feat.lookup_status
            not in {"NO_MATCH", "UNAVAILABLE", "ERROR", "RATE_LIMITED", "TIMEOUT", "INVALID_RESPONSE"}
            and getattr(rec, "record_category", "OBSERVATION") != "FAILED_LOOKUP"
            and bool(inner)
        )
        if is_positive:
            positive_providers.add(profile.underlying_provider)

        fresh_info = evaluate_record_freshness(
            rec.evidence_type,
            rec.collected_at_utc,
            now_utc=now_utc,
            policies=policies,
        )
        freshness_statuses.append(fresh_info["freshness_status"])
        if fresh_info["age_days"] is not None:
            max_age_days = max(max_age_days, fresh_info["age_days"])
        if fresh_info["is_stale"]:
            stale_evidence_ids.append(rec.id)

        source_details.append(
            {
                "evidence_id": rec.id,
                "source_name": feat.source_name,
                "underlying_provider": profile.underlying_provider,
                "display_name": profile.display_name,
                "reliability_category": profile.reliability_category.value,
                "is_primary_source": profile.is_primary_source,
                "reliability_weight": profile.reliability_weight,
                "lookup_status": feat.lookup_status,
                "counts_toward_corroboration": is_positive,
            }
        )
        freshness_details.append(
            {
                "evidence_id": rec.id,
                "evidence_type": rec.evidence_type,
                "collected_at_utc": feat.collected_at_iso,
                **fresh_info,
            }
        )

    if len(categories) == 1:
        overall_category = next(iter(categories)).value
    elif any(c in {
        SourceReliabilityCategory.PRIMARY_TECHNICAL_OBSERVATION,
        SourceReliabilityCategory.VERIFIED_PUBLIC_REGISTRY,
        SourceReliabilityCategory.STATIC_ARTIFACT_METADATA,
    } for c in categories):
        overall_category = SourceReliabilityCategory.MIXED_SOURCES.value
    else:
        overall_category = SourceReliabilityCategory.THIRD_PARTY_INTELLIGENCE.value

    if FreshnessStatus.STALE.value in freshness_statuses:
        overall_freshness = FreshnessStatus.STALE.value
    elif FreshnessStatus.AGING.value in freshness_statuses:
        overall_freshness = FreshnessStatus.AGING.value
    elif FreshnessStatus.FRESH.value in freshness_statuses:
        overall_freshness = FreshnessStatus.FRESH.value
    else:
        overall_freshness = FreshnessStatus.UNKNOWN.value

    corroboration_count = len(positive_providers)
    has_duplicate_provider_only = len(feats) >= 2 and len(all_providers) <= 1

    return {
        "corroboration_count": corroboration_count,
        "underlying_providers": sorted(positive_providers),
        "all_underlying_providers": sorted(all_providers),
        "raw_source_names": raw_source_names,
        "has_duplicate_provider_only": has_duplicate_provider_only,
        "has_primary_source": has_primary,
        "source_reliability_category": overall_category,
        "freshness_status": overall_freshness,
        "max_age_days": max_age_days if freshness_statuses else None,
        "stale_evidence_ids": sorted(set(stale_evidence_ids)),
        "source_details": source_details,
        "freshness_details": freshness_details,
    }


def serialize_policy_descriptor() -> Dict[str, Any]:
    """Return configurable source reliability and freshness rules for API transparency."""
    seen_providers: Dict[str, Dict[str, Any]] = {}
    for prof in DEFAULT_SOURCE_CATALOG.values():
        seen_providers.setdefault(
            prof.source_key,
            {
                "source_key": prof.source_key,
                "underlying_provider": prof.underlying_provider,
                "display_name": prof.display_name,
                "reliability_category": prof.reliability_category.value,
                "is_primary_source": prof.is_primary_source,
                "reliability_weight": prof.reliability_weight,
                "description": prof.description,
            },
        )
    freshness = [
        {
            "evidence_type": pol.evidence_type,
            "fresh_max_days": pol.fresh_max_days,
            "aging_max_days": pol.aging_max_days,
        }
        for pol in DEFAULT_FRESHNESS_POLICIES.values()
    ]
    return {
        "sources": list(seen_providers.values()),
        "freshness_policies": freshness,
    }
