from typing import Any, Dict, List, Optional

import httpx

from app.config import Settings
from app.models.enums import IdentifierType, OsintLookupStatus
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_config import SourceMetadata
from app.services.osint.ssrf_guard import SsrfBlockedError, execute_safe_http_request


class GitHubConnector(BaseOsintConnector):
    """Passive public repository metadata search via GitHub REST API."""

    MAX_RESULTS = 15

    metadata = SourceMetadata(
        source_name="github",
        display_name="GitHub Public Repositories",
        description="Searches public repository metadata referencing a domain, IP, URL, or file hash.",
        supported_types=[
            IdentifierType.DOMAIN,
            IdentifierType.IP_ADDRESS,
            IdentifierType.URL,
            IdentifierType.FILE_HASH,
        ],
        requires_api_key=False,
        usage_note="Public repository metadata only; optional GITHUB_TOKEN raises rate limits.",
        endpoint_reference="https://api.github.com/search/repositories",
    )

    def lookup(
        self,
        indicator: str,
        identifier_type: IdentifierType,
        settings: Settings,
        client: Optional[httpx.Client] = None,
    ) -> ConnectorOutput:
        url = "https://api.github.com/search/repositories"
        headers: Dict[str, str] = {"Accept": "application/vnd.github+json"}
        if settings.github_token.strip():
            headers["Authorization"] = f"Bearer {settings.github_token.strip()}"

        try:
            response = execute_safe_http_request(
                "GET",
                url,
                params={"q": f'"{indicator}"', "per_page": self.MAX_RESULTS},
                headers=headers,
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
                error_message="GitHub API request timed out.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        except httpx.HTTPError as exc:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"GitHub HTTP error: {type(exc).__name__}.",
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        if response.status_code == 429 or (
            response.status_code == 403
            and response.headers.get("x-ratelimit-remaining") == "0"
        ):
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.RATE_LIMITED,
                source_reference=url,
                error_message="GitHub API rate limit exceeded. Try later or configure GITHUB_TOKEN.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code == 401:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.UNAVAILABLE,
                source_reference=url,
                error_message="Configured GitHub token was rejected by the API.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )
        if response.status_code >= 400:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.ERROR,
                source_reference=url,
                error_message=f"GitHub API returned HTTP {response.status_code}.",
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
                error_message="GitHub API returned invalid JSON.",
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        total_count = int(payload.get("total_count") or 0)
        items = payload.get("items") or []
        if total_count == 0 or not items:
            return self._build_output(
                indicator=indicator,
                status=OsintLookupStatus.NO_MATCH,
                source_reference=url,
                normalized_data={"total_count": 0, "repositories": []},
                http_response=response,
                settings=settings,
                request_metadata={"method": "GET", "identifier_type": identifier_type.value},
            )

        repos: List[Dict[str, Any]] = []
        for repo in items[: self.MAX_RESULTS]:
            if not isinstance(repo, dict):
                continue
            repos.append(
                {
                    "full_name": repo.get("full_name"),
                    "html_url": repo.get("html_url"),
                    "description": repo.get("description"),
                    "language": repo.get("language"),
                    "stargazers_count": repo.get("stargazers_count", 0),
                    "updated_at": repo.get("updated_at"),
                }
            )

        return self._build_output(
            indicator=indicator,
            status=OsintLookupStatus.SUCCESS,
            source_reference=url,
            normalized_data={"total_count": total_count, "repositories": repos},
            http_response=response,
            settings=settings,
            request_metadata={"method": "GET", "identifier_type": identifier_type.value},
        )
