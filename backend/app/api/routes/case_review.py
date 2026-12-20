"""A read-only case projection. No provider calls, raw responses or mutations."""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.core.exceptions import AppException
from app.db.session import get_db
from app.models.correlation import CorrelationRelationship as Link
from app.models.evidence import EvidenceRecord as Record
from app.models.investigation_identifier import InvestigationIdentifier as Seed
from app.models.user import User
from app.services.investigation_service import _get_investigation_or_404, _ensure_can_view

router = APIRouter(prefix="/investigations/{investigation_id}", tags=["Case review"])
MAX_ROWS = 2000


def _read(db, case_id, model, *columns):
    query = (select(*columns).where(model.investigation_id == case_id)
             .order_by(model.id).limit(MAX_ROWS + 1))
    rows = db.execute(query).mappings().all()
    if len(rows) > MAX_ROWS:
        # Partial support sets would give misleading source-exclusion results.
        raise AppException(status_code=422, code="REVIEW_LIMIT",
                           message="This case exceeds 2,000 entries in a review section. Use the paginated ledger and graph.")
    return [dict(r) for r in rows]


@router.get("/review", summary="Read the evidence dependencies of saved findings")
def case_review(investigation_id: int, response: Response,
                db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    case = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(case, current_user)
    response.headers["Cache-Control"] = "private, no-store"
    records = _read(db, case.id, Record, Record.id, Record.source_name, Record.source_reference,
                    Record.collected_at_utc, Record.content_hash, Record.lookup_status,
                    Record.original_indicator, Record.evidence_type, Record.record_category)
    for record in records:
        t = record["collected_at_utc"]
        record["collected_at_utc"] = t.astimezone(timezone.utc) if t.tzinfo else t.replace(tzinfo=timezone.utc)
    findings = _read(db, case.id, Link, Link.id, Link.source_indicator, Link.target_indicator,
                     Link.source_evidence_ids, Link.target_evidence_ids, Link.rule_name,
                     Link.effective_confidence_label, Link.confidence_explanation,
                     Link.explanation, Link.limitations, Link.review_status,
                     Link.freshness_status, Link.conflict_status)
    seeds = _read(db, case.id, Seed, Seed.id, Seed.identifier_type, Seed.normalized_value)
    return {"id": case.id, "title": case.case_title, "ref": case.case_reference,
            "records": records, "links": findings, "identifiers": seeds}
