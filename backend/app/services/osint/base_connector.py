from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.raw_response_service import RawResponseCapture, capture_raw_response


@dataclass
class ConnectorOutput:
    """Standardized output contract returned by every OSINT connector."""

    source_name: str
    indicator: str
    lookup_status: OsintLookupStatus
    collected_at_utc: datetime
    source_reference: str
    normalized_data: Dict[str, Any] = field(default_factory=dict)
    error_message: Optional[str] = None
    raw_response: Optional[RawResponseCapture] = None


class BaseOsintConnector(ABC):
    """Abstract base class for passive OSINT connectors."""

    metadata: SourceMetadata

    @property
    def source_name(self) -> str:
        return self.metadata.source_name

    @abstractmethod
    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        """Execute a passive lookup for a validated, enrichment-eligible indicator."""

    def _build_output(
        self,
        *,
        indicator: str,
        status: OsintLookupStatus,
        source_reference: str,
        normalized_data: Optional[Dict[str, Any]] = None,
        error_message: Optional[str] = None,
        http_response: Optional[httpx.Response] = None,
        raw_payload: Any = None,
        raw_format: Optional[str] = None,
        content_type: Optional[str] = None,
        request_metadata: Optional[Dict[str, Any]] = None,
        settings: Optional[Settings] = None,
    ) -> ConnectorOutput:
        capture = capture_raw_response(
            http_response=http_response,
            raw_payload=raw_payload,
            raw_format=raw_format,
            content_type=content_type,
            request_metadata={
                "connector_name": self.source_name,
                "source_reference": source_reference,
                **(request_metadata or {}),
            },
            settings=settings,
        )
        return ConnectorOutput(
            source_name=self.source_name,
            indicator=indicator,
            lookup_status=status,
            collected_at_utc=datetime.now(timezone.utc),
            source_reference=source_reference,
            normalized_data=normalized_data or {},
            error_message=error_message,
            raw_response=capture,
        )
