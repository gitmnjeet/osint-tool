from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Response schema for basic application health check."""

    status: str
    service: str
    environment: str
    version: str
    timestamp: datetime


class DatabaseHealthResponse(BaseModel):
    """Response schema for database connectivity health check."""

    status: str
    database: str
    backend: str
    timestamp: datetime


class ErrorDetail(BaseModel):
    """Standardized error payload returned by centralized exception handlers."""

    code: str
    message: str
    details: Optional[Dict[str, Any]] = None


class ErrorResponse(BaseModel):
    """Envelope for API error responses."""

    error: ErrorDetail
    path: str
    timestamp: datetime
