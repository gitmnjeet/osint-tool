from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver
import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata


class DnsConnector(BaseOsintConnector):
    """Passive DNS resolver retrieving A, AAAA, MX, NS, and TXT records."""

    RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT")

    metadata = SourceMetadata(
        source_name="dns",
        display_name="DNS Resolution",
        description="Retrieves public A, AAAA, MX, NS, and TXT records via DNS.",
        supported_types=[IdentifierType.DOMAIN],
        requires_api_key=False,
        usage_note="Free standard DNS resolution; no active port or subdomain scanning.",
        endpoint_reference="dns://system-resolver",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
        resolver: Optional[dns.resolver.Resolver] = None,
    ) -> ConnectorOutput:
        source_ref = f"dns://{indicator}"
        active_resolver = resolver or dns.resolver.Resolver()
        active_resolver.timeout = settings.osint_connect_timeout_seconds
        active_resolver.lifetime = settings.osint_read_timeout_seconds

        records: Dict[str, List[Any]] = {}
        unavailable_types: List[str] = []
        failed_types: Dict[str, str] = {}
        nxdomain = False

        for rtype in self.RECORD_TYPES:
            try:
                answers = active_resolver.resolve(indicator, rtype)
                parsed: List[Any] = []
                for rdata in answers:
                    if rtype == "MX":
                        parsed.append(
                            {
                                "preference": int(rdata.preference),
                                "exchange": str(rdata.exchange).rstrip("."),
                            }
                        )
                    elif rtype == "TXT":
                        text_parts = [
                            chunk.decode("utf-8", errors="replace")
                            if isinstance(chunk, bytes)
                            else str(chunk)
                            for chunk in getattr(rdata, "strings", [])
                        ]
                        parsed.append("".join(text_parts) if text_parts else str(rdata).strip('"'))
                    else:
                        parsed.append(str(rdata).rstrip("."))
                if parsed:
                    records[rtype] = parsed
            except dns.resolver.NXDOMAIN:
                nxdomain = True
                break
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                unavailable_types.append(rtype)
            except dns.exception.Timeout:
                failed_types[rtype] = "DNS lookup timed out"
            except dns.exception.DNSException as exc:
                failed_types[rtype] = f"DNS error: {type(exc).__name__}"

        if nxdomain:
            raw_dns = {"domain": indicator, "nxdomain": True, "records": {}}
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=source_ref,
                normalized_data=raw_dns,
                raw_payload=raw_dns,
                raw_format="JSON",
                content_type="application/dns-json",
                settings=settings,
                request_metadata={"resolver": "dnspython", "record_types": list(self.RECORD_TYPES)},
            )

        if records:
            raw_dns = {
                "domain": indicator,
                "records": records,
                "unavailable_record_types": unavailable_types,
                "failed_record_types": failed_types,
            }
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.SUCCESS,
                source_reference=source_ref,
                normalized_data=raw_dns,
                error_message=(
                    "Some record types failed during resolution." if failed_types else None
                ),
                raw_payload=raw_dns,
                raw_format="JSON",
                content_type="application/dns-json",
                settings=settings,
                request_metadata={"resolver": "dnspython", "record_types": list(self.RECORD_TYPES)},
            )

        if failed_types and len(failed_types) == len(self.RECORD_TYPES):
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=source_ref,
                error_message="All DNS record queries timed out or failed.",
                raw_payload={"domain": indicator, "failed_record_types": failed_types},
                raw_format="JSON",
                content_type="application/dns-json",
                settings=settings,
                request_metadata={"resolver": "dnspython", "record_types": list(self.RECORD_TYPES)},
            )

        if failed_types:
            raw_dns = {
                "domain": indicator,
                "unavailable_record_types": unavailable_types,
                "failed_record_types": failed_types,
            }
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=source_ref,
                normalized_data=raw_dns,
                error_message="DNS resolution encountered lookup errors.",
                raw_payload=raw_dns,
                raw_format="JSON",
                content_type="application/dns-json",
                settings=settings,
                request_metadata={"resolver": "dnspython", "record_types": list(self.RECORD_TYPES)},
            )

        raw_dns = {
            "domain": indicator,
            "records": {},
            "unavailable_record_types": unavailable_types,
        }
        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.NO_MATCH,
            source_reference=source_ref,
            normalized_data=raw_dns,
            raw_payload=raw_dns,
            raw_format="JSON",
            content_type="application/dns-json",
            settings=settings,
            request_metadata={"resolver": "dnspython", "record_types": list(self.RECORD_TYPES)},
        )
