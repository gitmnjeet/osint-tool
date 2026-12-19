# TRACESUTRA — PHASE A COMPLETION REPORT
**Phase A: Database Migrations (Alembic) & Live Overview Dashboard Implementation**  
**Date:** 2026-12-19

---

## 1. Summary of Completed Work

Phase A introduced Alembic database migrations covering all 17 existing SQLAlchemy ORM models, safely stamped the existing SQLite database (`backend/tracesutra.db`) without modifying or losing any existing records, and replaced all synthetic business metrics in the Overview dashboard (`OverviewPage.jsx` / `demoDashboardData.js`) with live, permission-scoped SQLAlchemy aggregation queries via `GET /api/dashboard/overview`.

---

## 2. Files Modified & Created

### Backend
- **Created:**
  - `backend/alembic.ini` — Alembic CLI configuration (`prepend_sys_path = .`, fallback `sqlite:///./tracesutra.db`).
  - `backend/alembic/env.py` — Imports `app.models` (`Base.metadata` with all 17 ORM tables), dynamically resolves `DATABASE_URL` / `app.config.get_settings().database_url`, and enables `render_as_batch=True` + `compare_type=True` for SQLite compatibility.
  - `backend/alembic/script.py.mako` — Alembic migration template.
  - `backend/alembic/README` — Standard Alembic directory note.
  - `backend/alembic/versions/0001_initial_initial_schema_17_tables.py` — Initial baseline migration (`revision = '0001_initial'`, `down_revision = None`) creating and indexing all 17 existing tables cleanly (`upgrade()` and reverse-ordered `downgrade()`).
  - `backend/app/schemas/dashboard.py` — Pydantic response schemas (`DashboardOverviewResponse`, `DashboardSummarySchema`, `DashboardActivityPointSchema`, `DashboardBreakdownItemSchema`, `DashboardRecentInvestigationSchema`, `DashboardRecentActivitySchema`).
  - `backend/app/services/dashboard_service.py` — SQLAlchemy aggregation queries strictly scoped to permitted investigations (`ADMIN` global scope vs `INVESTIGATOR`/`VIEWER` creator/membership scope).
  - `backend/app/api/routes/dashboard.py` — `GET /api/dashboard/overview` authenticated endpoint.
  - `backend/tests/test_dashboard_and_migrations.py` — Automated tests for empty DB, KPI accuracy, role isolation (`ADMIN`, `INVESTIGATOR`, `VIEWER`), case isolation, and Alembic fresh `upgrade`/`downgrade`/`stamp` parity.
- **Modified:**
  - `backend/requirements.txt` — Added `alembic>=1.14.0` (`alembic==1.20.1` installed in `backend\.venv`).
  - `backend/app/api/__init__.py` — Registered `dashboard.router` under `/api`.

### Frontend
- **Created:**
  - `frontend/src/services/dashboardService.js` — Client wrapper `getDashboardOverview({ days })` calling `/api/dashboard/overview`.
- **Modified:**
  - `frontend/src/pages/OverviewPage.jsx` — Connected all 6 KPIs, 7-day UTC activity chart, evidence collection timeline chart, correlation support breakdown chart, recent investigations table, and recent investigation activity feed to live backend data with loading, empty, error+retry, and `VIEWER` read-only states (`isDemo={false}`).
  - `frontend/src/data/demoDashboardData.js` — Removed all synthetic KPI, chart, trust-distribution, and investigation row datasets; kept only an empty deprecation marker (`DEMO_DATA_REMOVED = true`).

### Documentation
- **Created:**
  - `docs/DATABASE_MIGRATIONS.md` — Documented Alembic commands for fresh installs, pre-existing SQLite stamping, schema parity checks, revision generation, and rollbacks.
  - `TRACESUTRA_PHASE_A_REPORT.md` — This Phase A completion report.

---

## 3. Database Migration Details

- **ORM Metadata Coverage:** All 17 models imported via `app.models`:
  `users`, `audit_logs`, `investigations`, `investigation_members`, `investigation_identifiers`, `osint_lookups`, `osint_lookup_results`, `evidence_records`, `integrity_verification_records`, `correlation_runs`, `correlation_relationships`, `correlation_warnings`, `apk_analyses`, `apk_permission_findings`, `apk_extracted_indicators`, `investigation_reports`, `copilot_messages`.
- **Existing SQLite Database Preservation (`backend/tracesutra.db`):**
  - Tested `alembic stamp head` + `alembic check` on a scratch copy of `backend/tracesutra.db` first (`No new upgrade operations detected.`).
  - Stamped `backend/tracesutra.db` at `0001_initial (head)` without dropping or altering existing tables or rows.
  - Verified `alembic current` -> `0001_initial (head)` and `alembic check` -> `No new upgrade operations detected.`.
- **Fresh Install & Rollback Verification:**
  - Tested `upgrade head` -> `compare_metadata` zero diffs -> `downgrade base` -> `upgrade head` on a fresh SQLite DB in `tests/test_dashboard_and_migrations.py`.
- **Migration Commands (run from `backend/`):**
  - Fresh DB: `.\.venv\Scripts\alembic.exe upgrade head`
  - Existing pre-Alembic DB: `.\.venv\Scripts\alembic.exe stamp head`
  - Parity & revision check: `.\.venv\Scripts\alembic.exe current` and `.\.venv\Scripts\alembic.exe check`
  - New migration after future model changes: `.\.venv\Scripts\alembic.exe revision --autogenerate -m "description"`
  - Rollback one step: `.\.venv\Scripts\alembic.exe downgrade -1`

---

## 4. Dashboard API Details

- **Endpoint:** `GET /api/dashboard/overview?days=7` (`days` bounded `1..30`)
- **Authentication & RBAC:** Requires authenticated session (`get_current_user`).
  - `ADMIN`: Aggregates across all persisted investigations.
  - `INVESTIGATOR` & `VIEWER`: Aggregates strictly across investigations where `Investigation.created_by == current_user.id` or `InvestigationMember.user_id == current_user.id`.
- **Returned Live Metrics:**
  - `summary`: `total_investigations`, `active_investigations`, `in_review_investigations`, `completed_investigations`, `archived_investigations`, `total_evidence_records`, `total_identifiers_analyzed`, `total_correlations`, `total_reports`.
  - `activity_series`: 7-day UTC daily series (`investigations_opened`, `evidence_added`, `correlations_found`), returning `0` on days with no records.
  - `confidence_distribution`: Persisted `CorrelationRelationship.confidence` counts (`HIGH`, `MEDIUM`, `LOW`, `INSUFFICIENT_DATA`).
  - `status_distribution`: Persisted investigation counts by status.
  - `recent_investigations`: Top 5 most recently updated permitted cases with grouped per-case `evidence_count`, `identifier_count`, and `correlation_count`.
  - `recent_activity`: Top 8 recent persisted events across investigations, evidence records, correlation runs, compiled reports, and static APK analyses scoped strictly to permitted cases.

---

## 5. Synthetic Data Removed vs. Retained

- **Removed:**
  - `DEMO_OVERVIEW_STATS` (`24`, `7`, `186`, `12`)
  - `DEMO_INVESTIGATION_ACTIVITY`
  - `DEMO_EVIDENCE_TIMELINE`
  - `DEMO_TRUST_DISTRIBUTION` (`92`, `61`, `33`)
  - `DEMO_RECENT_INVESTIGATIONS` (`DEMO-001`..`DEMO-004`)
  - Synthetic UI prototype banner and `isDemo` `"Sample"` tags on `OverviewPage.jsx` KPI cards.
- **Retained (Non-Metric Reference Guide Only):**
  - `TrustLegend` component (`frontend/src/components/TrustLegend.jsx`) remains on `OverviewPage.jsx` strictly as a static `"Classification Guide"` explaining trust concepts (no numeric metrics or sample values).

---

## 6. Test & Build Verification Results

| Check | Command | Result | Details |
|---|---|---|---|
| **Full Backend Test Suite** | `cd backend && .\.venv\Scripts\python.exe -m pytest -v` | **PASS** | **52 passed, 0 failed** in `18.76s` (`49` existing Phase 1–10 tests + `3` new tests in `tests/test_dashboard_and_migrations.py`; `1` existing `StarletteDeprecationWarning`). |
| **Alembic Live DB Parity** | `cd backend && .\.venv\Scripts\alembic.exe current && .\.venv\Scripts\alembic.exe check` | **PASS** | `0001_initial (head)` and `No new upgrade operations detected.` on `backend/tracesutra.db`. |
| **Frontend Production Build** | `cd frontend && npm run build` | **PASS** | `vite build` transformed **2,296 modules** cleanly in `12.39s` (`dist/index.html`, CSS `58.69 kB`, JS `1,327.89 kB`). |
| **Interactive Browser Verification (`OverviewPage`)** | Browser subagent on `http://127.0.0.1:5174/` | **INTERRUPTED (User Takeover)** | Stopped mid-run when user took control of `agent-tab-2` during QA Viewer sign-out; interactive browser E2E for empty-user signup state was not completed by the subagent. |

---

## 7. Known Limitations

1. **Test Transport Mocking:** Existing OSINT and external AI provider tests mock network transport; live external lookups require outbound network access and optional provider credentials.
2. **Overview Browser Check Interrupted:** Interactive browser verification of `OverviewPage.jsx` was halted by user tab takeover before the empty-user `/register` walkthrough finished; backend empty-DB and RBAC isolation are covered by automated `pytest` cases (`test_dashboard_requires_auth_and_empty_database`, `test_dashboard_kpis_roles_and_case_isolation`).
3. **Audit-Trail `init_db()` Coexistence:** `backend/app/db/init_db.py` (`Base.metadata.create_all`) remains in `main.py` lifespan for backward compatibility with local runs and in-memory test fixtures; future schema evolutions should add Alembic revisions and run `alembic upgrade head` before startup.
4. **Phase B+ Scope Pending:** Evidence Confidence labels (`Verified` / `Matching Indicator` / `Unverified Lead`), source reliability weighting, mandatory `>= 10`-char review reasons, and Cross-Case / Timeline / IQS engines remain scheduled for subsequent phases.

---

**Phase A is complete. Waiting for your approval before starting Phase B.**
