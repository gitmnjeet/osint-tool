from typing import Any, Dict, List, Optional

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.ssrf_guard import SsrfBlockedError, execute_safe_http_request


class ThreatFoxConnector(BaseOsintConnector):
    """Passive IOC lookup via official ThreatFox API v1."""

    metadata = SourceMetadata(
        source_name="threatfox",
        display_name="ThreatFox (abuse.ch)",
        description="Queries ThreatFox IOC database for URLs, domains, IPs, and file hashes.",
        supported_types=[
            IdentifierType.URL,
            IdentifierType.DOMAIN,
            IdentifierType.IP_ADDRESS,
            IdentifierType.FILE_HASH,
        ],
        requires_api_key=False,
        usage_note="Displays confidence metadata; matches are not proof of attribution.",
        endpoint_reference="https://threatfox-api.abuse.ch/api/v1/",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        url = "https://threatfox-api.abuse.ch/api/v1/"
        if identifier_type == IdentifierType.FILE_HASH:
            body = {"query": "search_hash", "hash": indicator}
        else:
            body = {"query": "search_ioc", "search_term": indicator}

        try:
            response = execute_safe_http_request(
                "POST",
                url,
                json_body=body,
                headers={"Accept": "application/json"},
                client=client,
                verify_dns=(client is None),
            )
        except SsrfBlockedError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=exc.message,
            )
        except httpx.TimeoutException:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.TIMEOUT,
                source_reference=url,
                error_message="ThreatFox API request timed out.",
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )
        except httpx.HTTPError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"ThreatFox HTTP error: {type(exc).__name__}.",
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )

        if response.status_code == 429:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.RATE_LIMITED,
                source_reference=url,
                error_message="ThreatFox API rate limit exceeded.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )
        if response.status_code in {401, 403}:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference=url,
                error_message="ThreatFox API requires authorization or is currently unavailable.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )
        if response.status_code >= 400:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"ThreatFox API returned HTTP {response.status_code}.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )

        try:
            payload: Dict[str, Any] = response.json()
        except ValueError:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.INVALID_RESPONSE,
                source_reference=url,
                error_message="ThreatFox API returned invalid JSON.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )

        query_status = str(payload.get("query_status") or "").lower()
        if query_status == "no_result":
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=url,
                normalized_data={"query_status": query_status, "matches": []},
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )
        if query_status != "ok":
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.INVALID_RESPONSE,
                source_reference=url,
                error_message=f"ThreatFox returned query_status '{query_status or 'unknown'}'.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )

        raw_matches = payload.get("data") or []
        matches: List[Dict[str, Any]] = []
        for entry in raw_matches[:15]:
            if not isinstance(entry, dict):
                continue
            matches.append(
                {
                    "id": entry.get("id"),
                    "ioc": entry.get("ioc"),
                    "ioc_type": entry.get("ioc_type"),
                    "threat_type": entry.get("threat_type"),
                    "malware_printable": entry.get("malware_printable"),
                    "confidence_level": entry.get("confidence_level"),
                    "first_seen": entry.get("first_seen"),
                    "last_seen": entry.get("last_seen"),
                    "reporter": entry.get("reporter"),
                    "tags": entry.get("tags") or [],
                }
            )

        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=url,
            normalized_data={
                "query_status": query_status,
                "match_count": len(matches),
                "matches": matches,
                "attribution_note": "ThreatFox IOC matches indicate reported threat telemetry, not proof of attribution.",
            },
            http_response=response,
            settings=settings,
            request_metadata={"method": "POST", "identifier_type": identifier_type.value},
        )
