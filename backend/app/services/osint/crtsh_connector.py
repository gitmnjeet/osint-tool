from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.ssrf_guard import SsrfBlockedError, execute_safe_http_request


class CrtShConnector(BaseOsintConnector):
    """Certificate Transparency lookup via crt.sh public logs."""

    MAX_DEDUPLICATED_CERTS = 40

    metadata = SourceMetadata(
        source_name="crtsh",
        display_name="Certificate Transparency (crt.sh)",
        description="Searches public Certificate Transparency logs for issued certificates and SAN names.",
        supported_types=[IdentifierType.DOMAIN],
        requires_api_key=False,
        usage_note="Free public CT logs; certificate presence is not proof of malicious activity.",
        endpoint_reference="https://crt.sh",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        url = "https://crt.sh/"
        source_ref = f"https://crt.sh/?q={indicator}"

        try:
            response = execute_safe_http_request(
                "GET",
                url,
                params={"q": indicator, "output": "json"},
                headers={"Accept": "application/json"},
                client=client,
                verify_dns=(client is None),
            )
        except SsrfBlockedError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=source_ref,
                error_message=exc.message,
            )
        except httpx.TimeoutException:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.TIMEOUT,
                source_reference=source_ref,
                error_message="crt.sh lookup timed out.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        except httpx.HTTPError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=source_ref,
                error_message=f"crt.sh HTTP error: {type(exc).__name__}.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        if response.status_code == 429:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.RATE_LIMITED,
                source_reference=source_ref,
                error_message="crt.sh rate limit exceeded.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code >= 400:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=source_ref,
                error_message=f"crt.sh returned HTTP {response.status_code}.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        try:
            raw_entries = response.json()
        except ValueError:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.INVALID_RESPONSE,
                source_reference=source_ref,
                error_message="crt.sh returned non-JSON output.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        if not isinstance(raw_entries, list) or len(raw_entries) == 0:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=source_ref,
                normalized_data={"certificate_count": 0, "unique_names": [], "certificates": []},
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        seen_certs: set[Tuple[str, str, str, str]] = set()
        unique_names: set[str] = set()
        certificates: List[Dict[str, Any]] = []

        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            common_name = str(item.get("common_name") or "").strip().lower()
            name_value = str(item.get("name_value") or "")
            issuer = str(item.get("issuer_name") or "").strip()
            not_before = str(item.get("not_before") or "").strip()
            not_after = str(item.get("not_after") or "").strip()
            serial = str(item.get("serial_number") or "").strip()

            for line in name_value.splitlines():
                clean_name = line.strip().lower()
                if clean_name:
                    unique_names.add(clean_name)
            if common_name:
                unique_names.add(common_name)

            dedup_key = (serial or common_name, issuer, not_before, not_after)
            if dedup_key in seen_certs:
                continue
            seen_certs.add(dedup_key)

            if len(certificates) < self.MAX_DEDUPLICATED_CERTS:
                certificates.append(
                    {
                        "common_name": common_name or None,
                        "issuer_name": issuer or None,
                        "not_before": not_before or None,
                        "not_after": not_after or None,
                        "serial_number": serial or None,
                    }
                )

        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=source_ref,
            normalized_data={
                "certificate_count": len(seen_certs),
                "unique_names": sorted(unique_names)[:100],
                "certificates": certificates,
                "note": "Certificate Transparency appearance reflects TLS issuance only, not maliciousness.",
            },
            http_response=response,
            settings=settings,
            request_metadata={"method": "GET", "identifier_type": identifier_type.value},
        )
