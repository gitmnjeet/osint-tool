from typing import Any, Dict, List, Optional

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.ssrf_guard import SsrfBlockedError, execute_safe_http_request


def _extract_registrar_name(entities: list) -> Optional[str]:
    """Extract only public registrar organization name; never expose private registrant PII."""
    for entity in entities or []:
        roles = [str(r).lower() for r in entity.get("roles", [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    return str(prop[3])
        if entity.get("handle"):
            return str(entity["handle"])
    return None


class RdapConnector(BaseOsintConnector):
    """Public RDAP connector for domain and IP registration metadata."""

    metadata = SourceMetadata(
        source_name="rdap",
        display_name="RDAP Registry",
        description="Retrieves public registration, registrar, and nameserver metadata via RDAP.",
        supported_types=[IdentifierType.DOMAIN, IdentifierType.IP_ADDRESS],
        requires_api_key=False,
        usage_note="Free public RDAP bootstrap; omits private registrant contact details.",
        endpoint_reference="https://rdap.org",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        resource = "domain" if identifier_type == IdentifierType.DOMAIN else "ip"
        url = f"https://rdap.org/{resource}/{indicator}"

        try:
            response = execute_safe_http_request(
                "GET",
                url,
                headers={"Accept": "application/rdap+json, application/json"},
                allow_redirects=True,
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
                error_message="RDAP lookup timed out.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        except httpx.HTTPError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"RDAP HTTP error: {type(exc).__name__}.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        if response.status_code == 404:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=url,
                normalized_data={"registered": False},
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code == 429:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.RATE_LIMITED,
                source_reference=url,
                error_message="RDAP service rate limit exceeded.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code >= 400:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"RDAP returned HTTP {response.status_code}.",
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
                error_message="RDAP returned invalid JSON.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        events: Dict[str, str] = {}
        for ev in payload.get("events", []) or []:
            action = ev.get("eventAction")
            date_val = ev.get("eventDate")
            if action and date_val:
                events[str(action)] = str(date_val)

        nameservers: List[str] = [
            str(ns.get("ldhName")).lower()
            for ns in (payload.get("nameservers") or [])
            if ns.get("ldhName")
        ]

        normalized: Dict[str, Any] = {
            "handle": payload.get("handle"),
            "ldh_name": payload.get("ldhName") or payload.get("name"),
            "registrar": _extract_registrar_name(payload.get("entities") or []),
            "registration_date": events.get("registration"),
            "expiration_date": events.get("expiration"),
            "last_changed_date": events.get("last changed"),
            "nameservers": nameservers,
            "status": payload.get("status") or [],
            "country": payload.get("country"),
        }

        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=url,
            normalized_data=normalized,
            http_response=response,
            settings=settings,
            request_metadata={"method": "GET", "identifier_type": identifier_type.value},
        )
