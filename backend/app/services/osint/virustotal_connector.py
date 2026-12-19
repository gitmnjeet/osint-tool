import base64
from typing import Any, Dict, Optional

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.ssrf_guard import SsrfBlockedError, execute_safe_http_request


class VirusTotalConnector(BaseOsintConnector):
    """Optional VirusTotal v3 passive lookup connector using server-side API key."""

    metadata = SourceMetadata(
        source_name="virustotal",
        display_name="VirusTotal",
        description="Optional passive multi-engine summary for domains, IPs, URLs, and hashes.",
        supported_types=[
            IdentifierType.DOMAIN,
            IdentifierType.IP_ADDRESS,
            IdentifierType.URL,
            IdentifierType.FILE_HASH,
        ],
        requires_api_key=True,
        usage_note="Optional: requires server-side VIRUSTOTAL_API_KEY and respects free-tier quotas.",
        endpoint_reference="https://www.virustotal.com/api/v3/",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        base_url = "https://www.virustotal.com/api/v3"
        api_key = settings.virustotal_api_key.strip()
        if not api_key:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference=base_url,
                error_message="VirusTotal is unavailable because VIRUSTOTAL_API_KEY is not configured.",
            )

        if identifier_type == IdentifierType.DOMAIN:
            url = f"{base_url}/domains/{indicator}"
        elif identifier_type == IdentifierType.IP_ADDRESS:
            url = f"{base_url}/ip_addresses/{indicator}"
        elif identifier_type == IdentifierType.FILE_HASH:
            url = f"{base_url}/files/{indicator}"
        elif identifier_type == IdentifierType.URL:
            url_id = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
            url = f"{base_url}/urls/{url_id}"
        else:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference=base_url,
                error_message=f"VirusTotal does not support {identifier_type.value}.",
            )

        try:
            response = execute_safe_http_request(
                "GET",
                url,
                headers={"x-apikey": api_key, "Accept": "application/json"},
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
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message="VirusTotal API request timed out.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        except httpx.HTTPError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"VirusTotal HTTP error: {type(exc).__name__}.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        if response.status_code == 404:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=url,
                normalized_data={"found": False},
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code == 429:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.RATE_LIMITED,
                source_reference=url,
                error_message="VirusTotal API quota or rate limit exceeded.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code in {401, 403}:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference=url,
                error_message="VirusTotal API key is unauthorized or lacks feature access.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code >= 400:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"VirusTotal returned HTTP {response.status_code}.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        try:
            attrs: Dict[str, Any] = (response.json().get("data") or {}).get("attributes") or {}
        except ValueError:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.INVALID_RESPONSE,
                source_reference=url,
                error_message="VirusTotal returned invalid JSON.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=url,
            normalized_data={
                "last_analysis_stats": attrs.get("last_analysis_stats") or {},
                "reputation": attrs.get("reputation"),
                "categories": attrs.get("categories") or {},
                "tags": attrs.get("tags") or [],
                "last_analysis_date": attrs.get("last_analysis_date"),
            },
            http_response=response,
            settings=settings,
            request_metadata={"method": "GET", "identifier_type": identifier_type.value},
        )
