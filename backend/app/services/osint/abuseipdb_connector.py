from typing import Any, Dict, Optional

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.ssrf_guard import SsrfBlockedError, execute_safe_http_request


class AbuseIpDbConnector(BaseOsintConnector):
    """Optional AbuseIPDB IP reputation connector using server-side API key."""

    metadata = SourceMetadata(
        source_name="abuseipdb",
        display_name="AbuseIPDB",
        description="Optional public IP abuse-report summary via AbuseIPDB v2 API.",
        supported_types=[IdentifierType.IP_ADDRESS],
        requires_api_key=True,
        usage_note="Optional: requires server-side ABUSEIPDB_API_KEY; skipped gracefully when unconfigured.",
        endpoint_reference="https://api.abuseipdb.com/api/v2/check",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        url = "https://api.abuseipdb.com/api/v2/check"
        api_key = settings.abuseipdb_api_key.strip()
        if not api_key:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference=url,
                error_message="AbuseIPDB is unavailable because ABUSEIPDB_API_KEY is not configured.",
            )

        try:
            response = execute_safe_http_request(
                "GET",
                url,
                params={"ipAddress": indicator, "maxAgeInDays": "90"},
                headers={"Key": api_key, "Accept": "application/json"},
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
                error_message="AbuseIPDB request timed out.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        except httpx.HTTPError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"AbuseIPDB HTTP error: {type(exc).__name__}.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        if response.status_code == 429:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.RATE_LIMITED,
                source_reference=url,
                error_message="AbuseIPDB quota or rate limit exceeded.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code in {401, 402, 403}:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference=url,
                error_message="AbuseIPDB key is unauthorized or lacks quota for this lookup.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code >= 400:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"AbuseIPDB returned HTTP {response.status_code}.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        try:
            payload: Dict[str, Any] = response.json().get("data") or {}
        except ValueError:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.INVALID_RESPONSE,
                source_reference=url,
                error_message="AbuseIPDB returned invalid JSON.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        total_reports = int(payload.get("totalReports") or 0)
        if total_reports == 0 and int(payload.get("abuseConfidenceScore") or 0) == 0:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=url,
                normalized_data={
                    "ip_address": payload.get("ipAddress", indicator),
                    "abuse_confidence_score": 0,
                    "total_reports": 0,
                    "country_code": payload.get("countryCode"),
                    "isp": payload.get("isp"),
                },
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=url,
            normalized_data={
                "ip_address": payload.get("ipAddress", indicator),
                "abuse_confidence_score": payload.get("abuseConfidenceScore", 0),
                "total_reports": total_reports,
                "country_code": payload.get("countryCode"),
                "isp": payload.get("isp"),
                "domain": payload.get("domain"),
                "usage_type": payload.get("usageType"),
                "last_reported_at": payload.get("lastReportedAt"),
            },
            http_response=response,
            settings=settings,
            request_metadata={"method": "GET", "identifier_type": identifier_type.value},
        )
