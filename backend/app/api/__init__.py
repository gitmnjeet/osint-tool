from fastapi import APIRouter

from app.api.routes import (
    apk_analysis,
    audit,
    auth,
    case_review,
    copilot,
    correlations,
    cross_case,
    dashboard,
    evidence,
    graph,
    health,
    identifiers,
    investigations,
    osint,
    reports,
    retention,
    timeline,
    users,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(dashboard.router)
api_router.include_router(investigations.router)
api_router.include_router(identifiers.router)
api_router.include_router(osint.router)
api_router.include_router(evidence.router)
api_router.include_router(correlations.router)
api_router.include_router(cross_case.router)
api_router.include_router(graph.router)
api_router.include_router(apk_analysis.router)
api_router.include_router(reports.router)
api_router.include_router(timeline.router)
api_router.include_router(copilot.router)
api_router.include_router(users.router)
api_router.include_router(retention.router)
api_router.include_router(audit.router)
api_router.include_router(case_review.router)
