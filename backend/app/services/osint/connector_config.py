from dataclasses import dataclass
from typing import FrozenSet, List

from app.config import Settings
from app.models.enums import IdentifierType


APPROVED_OUTBOUND_HOSTS: FrozenSet[str] = frozenset(
    {
        "rdap.org",
        "crt.sh",
        "api.github.com",
        "internetdb.shodan.io",
        "urlhaus-api.abuse.ch",
        "threatfox-api.abuse.ch",
        "api.abuseipdb.com",
        "www.virustotal.com",
    }
)


@dataclass(frozen=True)
class SourceMetadata:
    """Static descriptor for each passive OSINT source."""

    source_name: str
    display_name: str
    description: str
    supported_types: List[IdentifierType]
    requires_api_key: bool
    usage_note: str
    endpoint_reference: str

    def is_configured(self, settings: Settings) -> bool:
        if self.source_name == "abuseipdb":
            return bool(settings.abuseipdb_api_key.strip())
        if self.source_name == "virustotal":
            return bool(settings.virustotal_api_key.strip())
        return True
