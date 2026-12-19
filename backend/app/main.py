from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api import api_router
from app.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.db.init_db import init_db


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach standard HTTP security headers to every backend response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        settings = get_settings()
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.url.path.startswith("/api/auth"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("Pragma", "no-cache")
        if settings.is_production:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized HTTP request payloads before parsing into memory."""

    async def dispatch(self, request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                size = int(content_length)
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": {
                            "code": "INVALID_CONTENT_LENGTH",
                            "message": "Invalid Content-Length header.",
                            "details": None,
                        },
                        "path": request.url.path,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    },
                )

            settings = get_settings()
            if "/apk-analysis" in request.url.path and request.method.upper() == "POST":
                max_bytes = settings.apk_max_file_size_bytes + 1_048_576
            else:
                max_bytes = settings.max_request_body_bytes

            if size > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "REQUEST_TOO_LARGE",
                            "message": f"Request payload exceeds maximum allowed size ({max_bytes} bytes).",
                            "details": {"max_bytes": max_bytes},
                        },
                        "path": request.url.path,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    },
                )

        return await call_next(request)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Validate production security posture and initialize database schema on startup."""
    settings = get_settings()
    settings.validate_production_readiness()
    init_db()
    yield


def create_application() -> FastAPI:
    """Create and configure the hardened FastAPI application instance."""
    settings = get_settings()

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="TraceSutra – Investigator OSINT Assistant backend API.",
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )

    if "*" not in settings.trusted_hosts:
        application.add_middleware(
            TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts
        )

    application.add_middleware(RequestSizeLimitMiddleware)
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
        expose_headers=["Content-Disposition", "Retry-After"],
    )

    register_exception_handlers(application)
    application.include_router(api_router, prefix="/api")

    @application.get("/", tags=["Root"], summary="API root info")
    def read_root() -> dict[str, str]:
        return {
            "service": settings.app_name,
            "version": settings.app_version,
            "docs": "/docs" if settings.docs_enabled else "disabled",
            "health": "/api/health",
        }

    return application


app = create_application()
