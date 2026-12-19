from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.enums import (
    ConfidenceLevel,
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
    UserRole,
)
from app.models.user import User
from app.schemas.correlation import (
    CorrelationConflictsResponse,
    CorrelationDetailResponse,
    CorrelationListResponse,
    CorrelationRelationshipResponse,
    CorrelationReviewHistoryListResponse,
    CorrelationReviewRequest,
    CorrelationRunRequest,
    CorrelationRunResponse,
    CorrelationWarningsListResponse,
    SourceReliabilityPolicyResponse,
)
from app.services.correlation import correlation_engine

router = APIRouter(
    prefix="/investigations/{investigation_id}/correlations",
    tags=["Correlations"],
)


@router.post(
    "/run",
    response_model=CorrelationRunResponse,
    summary="Run rule-based correlation and false-link analysis",
)
def run_correlations(
    investigation_id: int,
    payload: Optional[CorrelationRunRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> CorrelationRunResponse:
    """Analyze technical evidence in an investigation for rule-based overlaps and warnings."""
    return correlation_engine.run_investigation_correlation(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        evidence_ids=payload.evidence_ids if payload else None,
    )


@router.post(
    "/re-evaluate",
    response_model=CorrelationRunResponse,
    summary="Re-evaluate confidence, freshness, and conflicts across case relationships",
)
def re_evaluate_correlations(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> CorrelationRunResponse:
    """Re-evaluate persisted confidence labels, source reliability, freshness, and conflicts."""
    return correlation_engine.re_evaluate_investigation_confidence(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
    )


@router.get(
    "",
    response_model=CorrelationListResponse,
    summary="List correlation relationships for an investigation",
)
def list_correlations(
    investigation_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    confidence: Optional[ConfidenceLevel] = Query(default=None),
    confidence_label: Optional[EvidenceConfidenceLabel] = Query(default=None),
    freshness_status: Optional[FreshnessStatus] = Query(default=None),
    conflict_status: Optional[ConflictStatus] = Query(default=None),
    rule_id: Optional[str] = Query(default=None, max_length=64),
    review_status: Optional[CorrelationReviewStatus] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=120),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CorrelationListResponse:
    """Return paginated correlation relationships and confidence counts."""
    return correlation_engine.list_investigation_correlations(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        page=page,
        page_size=page_size,
        confidence=confidence,
        confidence_label=confidence_label,
        freshness_status=freshness_status,
        conflict_status=conflict_status,
        rule_id=rule_id,
        review_status=review_status,
        search=search,
    )


@router.get(
    "/warnings",
    response_model=CorrelationWarningsListResponse,
    summary="List false-link warnings for an investigation",
)
def list_warnings(
    investigation_id: int,
    severity: Optional[str] = Query(default=None, max_length=32),
    warning_type: Optional[str] = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CorrelationWarningsListResponse:
    """Return potential false-link and data-quality warnings."""
    return correlation_engine.list_investigation_warnings(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        severity=severity,
        warning_type=warning_type,
    )


@router.get(
    "/source-reliability",
    response_model=SourceReliabilityPolicyResponse,
    summary="Get source reliability and freshness policy metadata for an investigation",
)
def get_source_reliability(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> SourceReliabilityPolicyResponse:
    """Return configurable source reliability profiles, freshness thresholds, and observed sources."""
    return correlation_engine.get_source_reliability_policy(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
    )


@router.get(
    "/{correlation_id}",
    response_model=CorrelationDetailResponse,
    summary="Get correlation relationship details with supporting evidence",
)
def get_correlation(
    investigation_id: int,
    correlation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CorrelationDetailResponse:
    """Return full explanation, warnings, conflicts, review history, and original evidence."""
    return correlation_engine.get_correlation_detail(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        correlation_id=correlation_id,
    )


@router.get(
    "/{correlation_id}/conflicts",
    response_model=CorrelationConflictsResponse,
    summary="Retrieve detected conflicts for a correlation relationship",
)
def get_correlation_conflicts(
    investigation_id: int,
    correlation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CorrelationConflictsResponse:
    """Return conflict warnings and incomplete-data flags affecting a relationship."""
    return correlation_engine.get_correlation_conflicts(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        correlation_id=correlation_id,
    )


@router.get(
    "/{correlation_id}/review-history",
    response_model=CorrelationReviewHistoryListResponse,
    summary="Retrieve immutable analyst review history for a relationship",
)
def get_correlation_review_history(
    investigation_id: int,
    correlation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CorrelationReviewHistoryListResponse:
    """Return complete immutable decision history with reviewer and UTC timestamps."""
    return correlation_engine.list_correlation_review_history(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        correlation_id=correlation_id,
    )


@router.patch(
    "/{correlation_id}/review",
    response_model=CorrelationRelationshipResponse,
    summary="Confirm or reject a correlation relationship with mandatory documented rationale",
)
def review_correlation(
    investigation_id: int,
    correlation_id: int,
    payload: CorrelationReviewRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> CorrelationRelationshipResponse:
    """Confirm, dismiss as false link, or mark a relationship for corroboration."""
    return correlation_engine.review_correlation_relationship(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        correlation_id=correlation_id,
        payload=payload,
    )
