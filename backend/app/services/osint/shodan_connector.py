from typing import Any, Dict, Optional

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.ssrf_guard import SsrfBlockedError, execute_safe_http_request


class ShodanInternetDbConnector(BaseOsintConnector):
    """Passive public IP metadata lookup via Shodan InternetDB."""

    metadata = SourceMetadata(
        source_name="shodan_internetdb",
        display_name="Shodan InternetDB",
        description="Retrieves passive open-port, hostname, CPE, and CVE references for public IPs.",
        supported_types=[IdentifierType.IP_ADDRESS],
        requires_api_key=False,
        usage_note="Free public InternetDB; returned services/CVEs are unverified indicators requiring review.",
        endpoint_reference="https://internetdb.shodan.io",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        url = f"https://internetdb.shodan.io/{indicator}"

        try:
            response = execute_safe_http_request(
                "GET",
                url,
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
                error_message="Shodan InternetDB request timed out.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        except httpx.HTTPError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"Shodan InternetDB HTTP error: {type(exc).__name__}.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        if response.status_code == 404:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=url,
                normalized_data={"ip": indicator, "ports": [], "vulns": []},
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code == 429:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.RATE_LIMITED,
                source_reference=url,
                error_message="Shodan InternetDB rate limit exceeded.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code >= 400:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"Shodan InternetDB returned HTTP {response.status_code}.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        try:
            payload: Dict[str, Any] = response.json()
        except ValueError:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.INVALID_RESPONSE,
                source_reference=url,
                error_message="Shodan InternetDB returned invalid JSON.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=url,
            normalized_data={
                "ip": payload.get("ip", indicator),
                "ports": payload.get("ports") or [],
                "hostnames": payload.get("hostnames") or [],
                "cpes": payload.get("cpes") or [],
                "vulns": payload.get("vulns") or [],
                "tags": payload.get("tags") or [],
                "review_note": "Unverified passive indicators requiring analyst corroboration.",
            },
            http_response=response,
            settings=settings,
            request_metadata={"method": "GET", "identifier_type": identifier_type.value},
        )
