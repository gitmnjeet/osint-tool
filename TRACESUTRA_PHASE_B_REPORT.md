# TRACESUTRA — PHASE B COMPLETION REPORT
**Phase B: Evidence Confidence Engine & Analyst Review Governance**  
**Date:** 2026-12-19

---

## 1. Summary of Completed Work

Phase B implemented an explainable, non-opaque **Evidence Confidence Engine** and **Analyst Review Governance** workflow across the backend, Alembic migrations, and React frontend while preserving all Phase 1–10 and Phase A features, existing evidence hashes, and strict case-level RBAC.

Key capabilities delivered:
1. **Explainable Confidence Classification Engine (`VERIFIED`, `MATCHING_INDICATOR`, `UNVERIFIED_LEAD`):** Deterministic rules evaluating source reliability, independent underlying-provider corroboration, configurable freshness policies, and cross-source conflict detection.
2. **Source Reliability & Freshness Engine:** Deduplicates module aliases from the same underlying provider (e.g., `virustotal` + `virustotal_v3` → `1` underlying source; `dns` + `dns_lookup` → `1` underlying source) while keeping independent feeds (such as `urlhaus` and `threatfox`) distinct, and flags stale records without deleting historical evidence.
3. **Explainable Conflict Detection:** Detects conflicting technical values across sources, historical vs. current DNS differences, conflicting verdict signals, and inconsistent timestamps, preventing automatic promotion when conflicts exist.
4. **Strict Analyst Review Governance:** Enforces mandatory written rationale (`>= 10` non-whitespace characters) on both Confirm and Reject decisions on frontend and backend, preserves rejected relationships and original evidence records, prevents duplicate identical review submissions (`409`), records audit logs, and stores immutable decision transitions in `correlation_review_history`.
5. **Frontend Integration:** Upgraded Correlation & Intelligence, Investigation Graph, Evidence Ledger (+ Evidence Detail Drawer), and Overview Dashboard with live confidence summaries, explainability drawers, immutable review histories, and accessible governance modals.

---

## 2. Confidence Engine, Source Reliability & Governance Rules

### Confidence Classifications (`EvidenceConfidenceLabel`)
- **`VERIFIED`**: Assigned when a relationship has been confirmed by an authorized analyst (`ADMIN` or case-edit `INVESTIGATOR`) with supporting evidence and documented rationale (`>= 10` non-whitespace characters). Explicit safeguard notes clarify that `VERIFIED` applies within the observed technical evidence and never proves identity, ownership, guilt, or legal admissibility.
- **`MATCHING_INDICATOR`**: Assigned automatically when at least two independent underlying technical providers support a sufficiently specific indicator within configured freshness windows and without unresolved conflicts or shared-infrastructure false-link disqualifiers.
- **`UNVERIFIED_LEAD`**: Assigned when supported by only one underlying source, when observations are stale or incomplete, when shared hosting/CDN/common infrastructure applies, or when technical conflicts prevent stronger promotion.

### Source Reliability & Freshness (`backend/app/services/correlation/source_reliability.py`)
- Configurable `DEFAULT_SOURCE_CATALOG` and `DEFAULT_FRESHNESS_POLICIES`:
  - `IP_ADDRESS`: fresh ≤ 14 days, aging ≤ 45 days (`STALE` thereafter)
  - `URL`: fresh ≤ 14 days, aging ≤ 60 days (`STALE` thereafter)
  - `DOMAIN`: fresh ≤ 30 days, aging ≤ 90 days (`STALE` thereafter)
  - `FILE_HASH`: fresh ≤ 180 days, aging ≤ 365 days (`STALE` thereafter)
  - `DEFAULT`: fresh ≤ 30 days, aging ≤ 90 days (`STALE` thereafter)
- Underlying provider canonicalization ensures repeated observations from module variants of the same provider count as `1` corroborating provider.

### Conflict Detection (`backend/app/services/correlation/conflict_detector.py`)
- Detects `CONFLICTING_TECHNICAL_VALUES`, `HISTORICAL_DNS_CONFLICT`, `CONFLICTING_VERDICT_SIGNALS`, and `INCONSISTENT_TIMESTAMPS`.
- Preserves all conflicting evidence and surfaces affected evidence IDs and explanations per relationship.

### Analyst Review Governance
- **Mandatory Rationale:** Whitespace-trimmed length must be at least **10 non-whitespace characters** (enforced inline in `ReviewGovernanceModal.jsx` and on backend after RBAC checks, returning HTTP `422` with `INVALID_REVIEW_REASON` when violated by authorized users).
- **RBAC Order of Enforcement:** `require_roles(ADMIN, INVESTIGATOR)` and case-edit checks execute prior to payload business-rule enforcement so `VIEWER` or unpermitted users reliably receive HTTP `403`.
- **Immutable Decision History:** Every `CONFIRMED`, `DISMISSED_FALSE_LINK`, or `NEEDS_CORROBORATION` submission inserts an append-only row into `correlation_review_history` capturing reviewer user ID, previous/new review status, previous/new confidence label, written reason, and UTC timestamp.
- **Duplicate Prevention & Preservation:** Submitting an identical status/rationale returns HTTP `409` (`DUPLICATE_REVIEW_SUBMISSION`). Rejected relationships remain stored (`DISMISSED_FALSE_LINK`) and never delete underlying `evidence_records`.

---

## 3. Database & Alembic Migration Details

- **Migration Revision:** `backend/alembic/versions/0002_phase_b_phase_b_confidence_governance.py` (`revision = '0002_phase_b'`, `down_revision = '0001_initial'`).
- **Existing Table Upgraded (`correlation_relationships` via SQLite batch migration):**
  - `confidence_label`, `effective_confidence_label`, `confidence_explanation`, `source_reliability_category`, `freshness_status`, `corroboration_count`, `conflict_status`, `evaluated_at_utc`, plus `CheckConstraint`s and indexes.
  - Safe SQL backfill populates existing records without dropping or resetting data.
- **New Table Created (`correlation_review_history`):**
  - Columns: `id`, `investigation_id` (FK), `correlation_id` (FK), `reviewed_by` (FK), `previous_review_status`, `new_review_status`, `previous_confidence_label`, `new_confidence_label`, `review_reason`, `supporting_evidence_ids`, `reviewed_at_utc`.
- **Live DB Status (`backend/tracesutra.db`):**
  - `alembic current`: `0002_phase_b (head)`
  - `alembic check`: `No new upgrade operations detected.`
  - Fresh `upgrade head` -> `downgrade -1` -> `upgrade head` verified cleanly via isolated test `test_alembic_phase_b_upgrade_and_downgrade_isolated`.

---

## 4. Backend API Endpoints Created / Upgraded

Prefix: `/api/investigations/{investigation_id}/correlations`
- `POST /run` — Runs rule-based correlations with Phase B confidence, freshness, reliability, and conflict evaluation (preserves previously existing unsupported relationships with warning `RELATIONSHIP_NO_LONGER_SUPPORTED`).
- `POST /re-evaluate` — Re-evaluates persisted relationships when new evidence or freshness aging changes state (`ADMIN` / edit `INVESTIGATOR`); also triggered automatically on new OSINT or APK evidence insertion in `evidence_service.py`.
- `GET ""` — Lists relationships with Phase B filters (`confidence_label`, `freshness_status`, `conflict_status`, plus existing filters and pagination).
- `GET /source-reliability` — Returns configurable source reliability catalog, freshness policies, and case source observations.
- `GET /{correlation_id}` — Returns full confidence explanation, reliability/freshness details, conflicts, immutable review history, and linked evidence metadata.
- `GET /{correlation_id}/conflicts` — Returns relationship-scoped conflict records.
- `GET /{correlation_id}/review-history` — Returns immutable chronological analyst review history.
- `PATCH /{correlation_id}/review` — Records Confirm/Reject/Needs-Corroboration decision with `>= 10` non-whitespace reason enforcement, immutable history write, and audit log entry.
- `GET /api/dashboard/overview` — Upgraded to return live `confidence_label_distribution` (`VERIFIED`, `MATCHING_INDICATOR`, `UNVERIFIED_LEAD`).

---

## 5. Files Created & Modified

### Backend
- **Created:**
  - `backend/alembic/versions/0002_phase_b_phase_b_confidence_governance.py`
  - `backend/app/services/correlation/source_reliability.py`
  - `backend/app/services/correlation/conflict_detector.py`
  - `backend/tests/test_confidence_governance.py`
- **Modified:**
  - `backend/app/models/enums.py`
  - `backend/app/models/correlation.py`
  - `backend/app/models/__init__.py`
  - `backend/app/schemas/correlation.py`
  - `backend/app/schemas/graph.py`
  - `backend/app/schemas/dashboard.py`
  - `backend/app/services/correlation/correlation_scoring.py`
  - `backend/app/services/correlation/false_link_detector.py`
  - `backend/app/services/correlation/correlation_engine.py`
  - `backend/app/services/graph_service.py`
  - `backend/app/services/evidence_service.py`
  - `backend/app/services/dashboard_service.py`
  - `backend/app/api/routes/correlations.py`
  - `backend/tests/test_correlations.py`

### Frontend
- **Created:**
  - `frontend/src/components/ReviewGovernanceModal.jsx`
- **Modified:**
  - `frontend/src/services/correlationService.js`
  - `frontend/src/components/ConfidenceBadge.jsx`
  - `frontend/src/components/CorrelationDetailDrawer.jsx`
  - `frontend/src/pages/CorrelationWorkspacePage.jsx`
  - `frontend/src/components/graph/CorrelationEdge.jsx`
  - `frontend/src/components/graph/GraphDetailDrawer.jsx`
  - `frontend/src/pages/InvestigationGraphPage.jsx`
  - `frontend/src/components/EvidenceDetailDrawer.jsx`
  - `frontend/src/pages/EvidenceLedgerPage.jsx`
  - `frontend/src/pages/OverviewPage.jsx`

---

## 6. Verification Results

### Automated Backend Suite (`backend\.venv\Scripts\python.exe -m pytest -v`)
- **Result:** **55 passed, 1 warning in 30.48s** (zero failures, zero skipped tests).
- Includes existing Phase 1–10 + Phase A regressions (52 tests) plus 3 new Phase B governance, corroboration, freshness, conflict, RBAC, and Alembic migration tests in `tests/test_confidence_governance.py`.

### Alembic Schema Parity (`backend\.venv\Scripts\alembic.exe current; .\.venv\Scripts\alembic.exe check`)
- **Result:** `0002_phase_b (head)` and `No new upgrade operations detected.`

### Frontend Production Build (`frontend\npm run build`)
- **Result:** Passed cleanly (`✓ 2297 modules transformed`, built in `18.08s`, `dist/` emitted).

### Live Browser E2E QA (`http://127.0.0.1:5174/` against isolated QA SQLite DB)
- **Login & Auth:** Signed in as `qa-inv@example.com` and redirected to `/`; zero post-auth 4xx/5xx API errors.
- **Overview (`/`):** Live **Evidence Confidence Classifications** rendered `Verified: 0`, `Matching Indicator: 0`, `Unverified Lead: 2` initially and updated to `Verified: 1`, `Matching Indicator: 0`, `Unverified Lead: 1` after relationship reviews.
- **Correlation & Intelligence (`/correlations`):** Verified explainable confidence evaluation, source reliability card, `< 10` non-whitespace character validation block in `ReviewGovernanceModal`, valid Reject (`DISMISSED_FALSE_LINK`, preserved record) and valid Confirm (`CONFIRMED`, `VERIFIED` effective label), plus **Immutable Decision History** updates.
- **Investigation Graph (`/graph`):** Verified both confirmed (`VERIFIED`) and rejected (`REJECTED`) edges remained rendered and inspectable in `GraphDetailDrawer` with review reason, history, and Confirm/Reject actions.
- **Evidence Ledger (`/evidence`):** Verified **Evidence-Linked Confidence & Review Decisions** section and `EvidenceDetailDrawer` linked correlation section while original SHA-256 Content Hash, Previous Chain Hash, and Current Chain Hash remained intact.
- **Responsive Mobile (`390x844`):** Verified zero horizontal overflow on `/` and `/correlations` with clean card stacking and mobile drawer navigation.

---

## 7. Known Limitations & Remaining Notes

1. **Investigation Graph Minor UI Notes:**
   - React logs a non-fatal prop warning in the browser console on `/graph` regarding a `colorMode` DOM prop (`react-dom_client.js`).
   - When multiple relationships connect the exact same pair of indicators (e.g., `RULE_SHARED_IP` and `RULE_DNS_MATCH` between `alpha.example` and `beta.example`), edge midpoint labels stack on the same coordinates, making the underlying label slightly harder to click directly on the canvas (all relationships remain independently selectable from `/correlations`).
2. **Static Threshold Configuration:** Freshness windows and source reliability profiles live in `backend/app/services/correlation/source_reliability.py`; administrative runtime editing UI is not included in Phase B.
3. **Checkpoint Scope:** Phase B completed and verified. No Phase C modules were started. Waiting for user approval before beginning Phase C.
