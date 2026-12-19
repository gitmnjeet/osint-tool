import ipaddress
import socket
from typing import Iterable, Set
from urllib.parse import urljoin, urlsplit

import httpx

from app.config import get_settings
from app.core.exceptions import AppException
from app.services.osint.connector_config import APPROVED_OUTBOUND_HOSTS


class SsrfBlockedError(AppException):
    """Raised when an outbound request violates SSRF allowlist or IP safety rules."""

    def __init__(self, message: str) -> None:
        super().__init__(status_code=400, code="SSRF_BLOCKED", message=message)


def _is_public_global_ip(raw_ip: str) -> bool:
    ip_obj = ipaddress.ip_address(raw_ip)
    return (
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def validate_destination_host(hostname: str, port: int = 443) -> None:
    """Resolve hostname and verify all destination IPs are globally routable."""
    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if not _is_public_global_ip(str(ip_literal)):
            raise SsrfBlockedError(
                f"Outbound destination IP '{hostname}' is non-public and blocked by SSRF policy."
            )
        return

    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SsrfBlockedError(f"Unable to resolve approved host '{hostname}'.") from exc

    resolved_ips = {info[4][0] for info in addr_infos if info[4]}
    if not resolved_ips:
        raise SsrfBlockedError(f"No IP addresses resolved for '{hostname}'.")

    for raw_ip in resolved_ips:
        if not _is_public_global_ip(raw_ip):
            raise SsrfBlockedError(
                f"Destination host '{hostname}' resolved to non-public IP '{raw_ip}' and was blocked."
            )


def validate_outbound_url(
    url: str,
    *,
    allowed_hosts: Set[str] = APPROVED_OUTBOUND_HOSTS,
    allow_dynamic_https_host: bool = False,
    verify_dns: bool = True,
) -> str:
    """Validate that an outbound URL uses HTTPS, an approved host, and safe public IPs."""
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise SsrfBlockedError("Only HTTPS outbound requests are permitted.")

    if parsed.username or parsed.password:
        raise SsrfBlockedError("Credentials in outbound URLs are prohibited.")

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise SsrfBlockedError("Outbound URL is missing a hostname.")

    if not allow_dynamic_https_host and hostname not in allowed_hosts:
        raise SsrfBlockedError(
            f"Outbound host '{hostname}' is not in the approved OSINT source allowlist."
        )

    port = parsed.port or 443
    if port != 443:
        raise SsrfBlockedError("Outbound OSINT requests are restricted to HTTPS port 443.")

    if verify_dns:
        validate_destination_host(hostname, port=port)

    return url


def execute_safe_http_request(
    method: str,
    url: str,
    *,
    headers: dict | None = None,
    params: dict | None = None,
    json_body: dict | None = None,
    data_body: dict | None = None,
    allow_redirects: bool = False,
    max_redirects: int = 3,
    client: httpx.Client | None = None,
    verify_dns: bool = True,
) -> httpx.Response:
    """Execute an SSRF-hardened outbound HTTPS request with strict timeouts and redirect checks."""
    settings = get_settings()
    timeout = httpx.Timeout(
        connect=settings.osint_connect_timeout_seconds,
        read=settings.osint_read_timeout_seconds,
        write=5.0,
        pool=5.0,
    )

    current_url = validate_outbound_url(url, verify_dns=verify_dns)
    request_headers = {"User-Agent": "TraceSutra-OSINT/0.1 (Passive-Research)"}
    if headers:
        request_headers.update(headers)

    owns_client = client is None
    http_client = client or httpx.Client(timeout=timeout, follow_redirects=False)

    try:
        hops = 0
        while True:
            if hops == 0:
                response = http_client.request(
                    method=method.upper(),
                    url=current_url,
                    headers=request_headers,
                    params=params,
                    json=json_body,
                    data=data_body,
                    timeout=timeout,
                    follow_redirects=False,
                )
            else:
                response = http_client.request(
                    method="GET",
                    url=current_url,
                    headers=request_headers,
                    timeout=timeout,
                    follow_redirects=False,
                )

            if allow_redirects and response.is_redirect and hops < max_redirects:
                location = response.headers.get("location")
                if not location:
                    return response
                next_url = urljoin(current_url, location)
                current_url = validate_outbound_url(
                    next_url,
                    allow_dynamic_https_host=True,
                    verify_dns=verify_dns,
                )
                hops += 1
                continue

            return response
    finally:
        if owns_client:
            http_client.close()
