from typing import Dict, List, Optional

from app.config import Settings
from app.models.enums import IdentifierType
from app.schemas.osint import OsintSourceDescriptor
from app.services.osint.abuseipdb_connector import AbuseIpDbConnector
from app.services.osint.base_connector import BaseOsintConnector
from app.services.osint.crtsh_connector import CrtShConnector
from app.services.osint.dns_connector import DnsConnector
from app.services.osint.github_connector import GitHubConnector
from app.services.osint.rdap_connector import RdapConnector
from app.services.osint.shodan_connector import ShodanInternetDbConnector
from app.services.osint.threatfox_connector import ThreatFoxConnector
from app.services.osint.urlhaus_connector import UrlhausConnector
from app.services.osint.virustotal_connector import VirusTotalConnector

_CONNECTORS: List[BaseOsintConnector] = [
    DnsConnector(),
    RdapConnector(),
    CrtShConnector(),
    GitHubConnector(),
    ShodanInternetDbConnector(),
    UrlhausConnector(),
    ThreatFoxConnector(),
    AbuseIpDbConnector(),
    VirusTotalConnector(),
]

_CONNECTOR_MAP: Dict[str, BaseOsintConnector] = {
    connector.source_name: connector for connector in _CONNECTORS
}


def get_all_connectors() -> List[BaseOsintConnector]:
    """Return all registered passive OSINT connectors."""
    return list(_CONNECTORS)


def get_connector(source_name: str) -> Optional[BaseOsintConnector]:
    """Return a connector by normalized source name."""
    return _CONNECTOR_MAP.get(source_name.strip().lower())


def list_source_descriptors(settings: Settings) -> List[OsintSourceDescriptor]:
    """Return public-safe metadata for all sources without leaking server API keys."""
    return [
        OsintSourceDescriptor(
            source_name=c.metadata.source_name,
            display_name=c.metadata.display_name,
            description=c.metadata.description,
            supported_types=c.metadata.supported_types,
            requires_api_key=c.metadata.requires_api_key,
            configured=c.metadata.is_configured(settings),
            usage_note=c.metadata.usage_note,
        )
        for c in _CONNECTORS
    ]


def select_connectors_for_lookup(
    identifier_type: IdentifierType,
    requested_sources: Optional[List[str]] = None,
) -> List[BaseOsintConnector]:
    """Select eligible connectors matching the identifier type and optional source filter."""
    if requested_sources:
        selected: List[BaseOsintConnector] = []
        for name in requested_sources:
            connector = get_connector(name)
            if connector and identifier_type in connector.metadata.supported_types:
                selected.append(connector)
        return selected

    return [c for c in _CONNECTORS if identifier_type in c.metadata.supported_types]
