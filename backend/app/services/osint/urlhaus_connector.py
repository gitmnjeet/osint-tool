from typing import Any, Dict, Optional

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.ssrf_guard import SsrfBlockedError, execute_safe_http_request


class UrlhausConnector(BaseOsintConnector):
    """Passive threat-intel lookup via official URLhaus API v1."""

    metadata = SourceMetadata(
        source_name="urlhaus",
        display_name="URLhaus (abuse.ch)",
        description="Checks URLs, domains, IPs, and MD5/SHA-256 hashes against URLhaus.",
        supported_types=[
            IdentifierType.URL,
            IdentifierType.DOMAIN,
            IdentifierType.IP_ADDRESS,
            IdentifierType.FILE_HASH,
        ],
        requires_api_key=False,
        usage_note="Uses official URLhaus v1 API; distinguishes no-match from unavailable/error.",
        endpoint_reference="https://urlhaus-api.abuse.ch/v1/",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        if identifier_type == IdentifierType.URL:
            url = "https://urlhaus-api.abuse.ch/v1/url/"
            form_data = {"url": indicator}
        elif identifier_type in {IdentifierType.DOMAIN, IdentifierType.IP_ADDRESS}:
            url = "https://urlhaus-api.abuse.ch/v1/host/"
            form_data = {"host": indicator}
        elif identifier_type == IdentifierType.FILE_HASH:
            if len(indicator) == 32:
                form_data = {"md5_hash": indicator}
            elif len(indicator) == 64:
                form_data = {"sha256_hash": indicator}
            else:
                return self._build_output(
                    indicator=indicator,
                    status=OsintLookupStatus.UNAVAILABLE,
                    source_reference="https://urlhaus-api.abuse.ch/v1/payload/",
                    error_message="URLhaus payload lookup supports MD5 and SHA-256 hashes only.",
                )
            url = "https://urlhaus-api.abuse.ch/v1/payload/"
        else:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference="https://urlhaus-api.abuse.ch/v1/",
                error_message=f"URLhaus does not support {identifier_type.value}.",
            )

        try:
            response = execute_safe_http_request(
                "POST",
                url,
                data_body=form_data,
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
                error_message="URLhaus API request timed out.",
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )
        except httpx.HTTPError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"URLhaus HTTP error: {type(exc).__name__}.",
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )

        if response.status_code == 429:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.RATE_LIMITED,
                source_reference=url,
                error_message="URLhaus API rate limit exceeded.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )
        if response.status_code in {401, 403}:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference=url,
                error_message="URLhaus API access requires an authorized Auth-Key or is unavailable.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )
        if response.status_code >= 400:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"URLhaus API returned HTTP {response.status_code}.",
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
                error_message="URLhaus API returned invalid JSON.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )

        query_status = str(payload.get("query_status") or "").lower()
        if query_status == "no_results":
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=url,
                normalized_data={"query_status": query_status, "matched": False},
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )
        if query_status != "ok":
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.INVALID_RESPONSE,
                source_reference=url,
                error_message=f"URLhaus returned query_status '{query_status or 'unknown'}'.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "POST", "identifier_type": identifier_type.value},
            )

        normalized = {
            "query_status": query_status,
            "matched": True,
            "id": payload.get("id"),
            "urlhaus_reference": payload.get("urlhaus_reference"),
            "url_status": payload.get("url_status"),
            "threat": payload.get("threat"),
            "date_added": payload.get("date_added"),
            "tags": payload.get("tags") or [],
            "url_count": payload.get("url_count"),
            "urls_sample": [
                {
                    "url": item.get("url"),
                    "url_status": item.get("url_status"),
                    "threat": item.get("threat"),
                    "date_added": item.get("date_added"),
                }
                for item in (payload.get("urls") or [])[:10]
                if isinstance(item, dict)
            ],
        }
        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=str(payload.get("urlhaus_reference") or url),
            normalized_data=normalized,
            http_response=response,
            settings=settings,
            request_metadata={"method": "POST", "identifier_type": identifier_type.value},
        )
