# TRACESUTRA — PHASE 1 COMPLETE PROJECT AUDIT & BLUEPRINT v1.2 GAP ANALYSIS

**Project:** TraceSutra – Investigator OSINT Assistant (Web Application)  
**Audit Date:** 2026-12-19  
**Scope:** Complete read-only inspection of frontend (`frontend/`), backend (`backend/`), database models (`backend/app/models/`), API endpoints, security controls, test suite, and production build against **TraceSutra Solution Blueprint v1.2**.  
**Rule Compliance:** No source code, modules, dependencies, authentication, RBAC, or database schemas were modified during this audit.

---

## Executive Summary

TraceSutra currently implements a modular **14-module React + Vite + Tailwind CSS v4 frontend** backed by a **FastAPI + SQLAlchemy + SQLite backend** with **17 persisted ORM tables**, Argon2id + HS256 JWT (HttpOnly cookie + Bearer) authentication, three system roles (`ADMIN`, `INVESTIGATOR`, `VIEWER`), case-level ACLs (`OWNER`, `EDITOR`, `VIEWER`), tamper-evident SHA-256 evidence chaining, 9 live/optional passive OSINT connectors, a rule-based correlation engine, React Flow interactive graph visualization, static APK analysis, 9-section PDF/JSON/CSV investigation reports, and a case-scoped Explainable AI Copilot.

Compared against **TraceSutra Solution Blueprint v1.2**:
- **Core Case, Identifier, OSINT (9 connectors), Evidence Hash-Chaining, Graph Visualization, Static APK Analysis, PDF/JSON/CSV Reporting, and Copilot Guardrails** are substantially built (`IMPLEMENTED` or `PARTIAL`).
- **Three Blueprint v1.2 modules** (`Cross-Case Intelligence`, `Investigation Timeline`, `Investigation Quality Score`) currently exist **only as UI navigation shells** displaying explicit `"Planned Engine"` development status notices with **zero** backend endpoints, models, or engines (`MISSING` on backend, `PARTIAL` UI shell overall).
- **Important Blueprint v1.2 feature gaps** exist in:
  1. **Overview Dashboard**: Still displays synthetic preview data from `demoDashboardData.js` instead of live backend metrics.
  2. **Evidence Confidence & Source Reliability**: Uses `HIGH`/`MEDIUM`/`LOW`/`INSUFFICIENT_DATA` (`Verified`/`Matching Indicator`/`Unverified Lead` exist only in demo Overview components), lacks source reliability weighting, continuous freshness scoring, semantic conflict detection, and mandatory `>= 10`-character written review reasons.
  3. **OSINT & File Analysis Integrations**: `ExifTool`, `Maigret`, and `SpiderFoot` are completely missing; non-APK general file analysis is unsupported; `URLhaus` and `ThreatFox` lack `Auth-Key` config/header support.
  4. **Evidence Ledger & Reports**: Raw upstream OSINT HTTP/DNS responses are discarded in favor of sanitized normalized JSON; external/offline checkpoint anchoring is not implemented; `GraphML` export and embedded graph diagrams inside PDF reports are missing; `final_chain_hash` is not surfaced as a dedicated top-level field in Report Section 9.
  5. **Security & Operations**: No encryption at rest (`sqlite:///./tracesutra.db` unencrypted), no Alembic database migrations (`Base.metadata.create_all` only), in-memory single-process rate limiting, stateless non-revocable JWTs on logout, and no automated data retention / purge policy.

---

## 1. Existing Architecture Overview

```text
Browser (React 19 + Vite 6 + Tailwind v4 + React Flow + Recharts)
   │  credentials: "include" (HttpOnly Cookie + JSON API via /api proxy)
   ▼
FastAPI Application (backend/app/main.py) — prefix /api
   ├── Core Security: Argon2id + HS256 JWT (deps.py, security.py) + In-Memory Sliding Rate Limiter
   ├── RBAC & Case ACL: ADMIN / INVESTIGATOR / VIEWER + OWNER / EDITOR / VIEWER
   ├── Services Layer:
   │     ├── Identifier Validators (7 types) + Detector + Normalizer
   │     ├── Passive OSINT Registry (9 connectors) + SSRF Guard (HTTPS/443 + host allowlist + DNS IP check)
   │     ├── Tamper-Evident Evidence Ledger (Canonical JSON + SHA-256 chain + SQLite BEGIN IMMEDIATE / FOR UPDATE)
   │     ├── Rule-Based Correlation Engine (5 rules + False-Link Detector + Graph Builder)
   │     ├── Static APK Analyzer (Zip validator + Binary AXML + X.509 Cert + Regex Indicator Extractor)
   │     ├── Report Compiler (9 sections + ReportLab PDF / JSON / CSV)
   │     └── Explainable AI Copilot (Case-scoped context + Prompt scrubbing + Rule-Based / OpenAI / Gemini)
   └── Persistence: SQLAlchemy 2.0 ORM (17 tables) ─► SQLite (tracesutra.db, FK=ON, busy_timeout=5000)
```

---

## 2. Existing Frontend and Backend Structure

### Frontend (`frontend/src/`)
- **Entry & Routing:** `App.jsx`, `main.jsx`, `routes/AppRoutes.jsx`, `layouts/MainLayout.jsx`, `context/AuthContext.jsx`, `components/ProtectedRoute.jsx`
- **Navigation & Shared UI:** `components/Sidebar.jsx` (14 entries across 3 groups: `MAIN WORKSPACE`, `EVIDENCE & REPORTING`, `TOOLS & ACCOUNT`), `components/TopNavbar.jsx`, `components/PageHeader.jsx`, `components/StatCard.jsx`, `components/ChartCard.jsx`, `components/DataTable.jsx`, `components/EmptyState.jsx`, `components/LoadingState.jsx`, `components/StatusBadge.jsx`, `components/ConfidenceBadge.jsx`, `components/IntegrityBadge.jsx`, `components/TrustBadge.jsx`, `components/TrustLegend.jsx`
- **Modals & Drawers:** `InvestigationFormModal.jsx`, `AddMemberModal.jsx`, `EvidenceDetailDrawer.jsx`, `CorrelationDetailDrawer.jsx`, `components/graph/{IndicatorNode,CorrelationEdge,GraphFilterSidebar,GraphLegend,GraphDetailDrawer,graphConstants}.jsx`
- **Pages (17 route components):**
  - Core/Auth: `LoginPage.jsx`, `RegisterPage.jsx`, `ProfilePage.jsx`, `SettingsPage.jsx`
  - 14 Module Routes: `OverviewPage.jsx`, `InvestigationsPage.jsx`, `InvestigationDetailPage.jsx`, `IdentifierAnalyzerPage.jsx`, `OsintLookupPage.jsx`, `CorrelationWorkspacePage.jsx`, `InvestigationGraphPage.jsx`, `CrossCaseIntelligencePage.jsx`, `InvestigationTimelinePage.jsx`, `EvidenceLedgerPage.jsx`, `InvestigationQualityPage.jsx`, `ReportsPage.jsx`, `ReportPreviewPage.jsx`, `InvestigationCopilot.jsx`, `ApkAnalysisPage.jsx`
- **API Services (`frontend/src/services/`):** `api.js`, `adminService.js`, `apkService.js`, `authService.js`, `copilotService.js`, `correlationService.js`, `evidenceService.js`, `graphService.js`, `healthService.js`, `identifierService.js`, `investigationService.js`, `osintService.js`, `reportService.js`
- **Demo Data:** `frontend/src/data/demoDashboardData.js` (used by `OverviewPage.jsx`)

### Backend (`backend/app/`)
- **App & Config:** `main.py`, `config.py`, `cli/bootstrap_admin.py`
- **Core & DB:** `core/{deps,exceptions,rate_limit,security}.py`, `db/{base,init_db,session}.py`
- **API Routes (`backend/app/api/routes/`):** `health.py`, `auth.py`, `users.py`, `audit.py`, `investigations.py`, `identifiers.py`, `osint.py`, `evidence.py`, `correlations.py`, `graph.py`, `apk_analysis.py`, `reports.py`, `copilot.py`
- **Services (`backend/app/services/`):** `auth_service.py`, `user_service.py`, `audit_service.py`, `health_service.py`, `investigation_service.py`, `identifier_service.py`, `identifier_detector.py`, `identifier_normalizer.py`, `osint_service.py`, `evidence_service.py`, `evidence_hash.py`, `evidence_export_service.py`, `graph_service.py`, `report_service.py`, `report_export_service.py`
- **Sub-packages:** `validators/` (7 identifier validators), `osint/` (9 connectors + `ssrf_guard.py`, `connector_registry.py`, `connector_config.py`, `base_connector.py`), `correlation/` (5 modules), `apk/` (6 modules), `copilot/` (5 modules)

---

## 3. Existing Database Models and Tables

All **17 ORM models** are registered in `backend/app/models/__init__.py` using `Base` (`backend/app/db/base.py`) with standardized naming conventions (`ix`, `uq`, `ck`, `fk`, `pk`). All timestamp columns use `DateTime(timezone=True)` defaulting to UTC.

| # | Table Name | Model File | Key Columns & Constraints |
|---|---|---|---|
| 1 | `users` | `user.py` | `id` (PK), `full_name`, `email` (UNIQUE, idx), `password_hash`, `role` (CK: `ADMIN`/`INVESTIGATOR`/`VIEWER`), `is_active`, `created_at`, `updated_at` |
| 2 | `audit_logs` | `audit_log.py` | `id` (PK), `user_id` (FK `users.id` `SET NULL`), `action` (idx), `resource_type` (idx), `resource_id` (idx), `timestamp` (idx), `details` (JSON) |
| 3 | `investigations` | `investigation.py` | `id` (PK), `case_title`, `case_description`, `case_reference` (UNIQUE), `investigation_purpose`, `status` (CK: `ACTIVE`/`IN_REVIEW`/`COMPLETED`/`ARCHIVED`), `created_by` (FK `RESTRICT`), `created_at`, `updated_at` |
| 4 | `investigation_members` | `investigation_member.py` | `id` (PK), `investigation_id` (FK `CASCADE`), `user_id` (FK `CASCADE`), `permission` (CK: `OWNER`/`EDITOR`/`VIEWER`), `added_at`; UNIQUE `(investigation_id, user_id)` |
| 5 | `investigation_identifiers` | `investigation_identifier.py` | `id` (PK), `investigation_id` (FK `CASCADE`), `identifier_type` (CK 7 types), `original_value`, `normalized_value`, `validation_status` (CK `VALID`/`INVALID`/`NEEDS_REVIEW`), `classification`, `details` (JSON), `added_by`; UNIQUE `(investigation_id, identifier_type, normalized_value)` |
| 6 | `osint_lookups` | `osint_lookup.py` | `id` (PK), `investigation_id` (FK `CASCADE`, nullable), `identifier_type` (CK 7 types), `original_value`, `normalized_value`, `requested_sources` (JSON), `saved_to_investigation`, `initiated_by`, `created_at` |
| 7 | `osint_lookup_results` | `osint_lookup.py` | `id` (PK), `lookup_id` (FK `CASCADE`), `investigation_id` (FK `CASCADE`, nullable), `source_name`, `indicator`, `lookup_status` (CK 5 statuses), `collected_at_utc`, `source_reference`, `normalized_data` (JSON), `error_message` |
| 8 | `evidence_records` | `evidence.py` | `id` (PK), `investigation_id` (FK `CASCADE`), `osint_result_id` (FK `SET NULL`), `evidence_type`, `source_name`, `source_reference`, `original_indicator`, `normalized_data` (JSON), `collected_at_utc`, `created_by`, `content_hash`, `previous_chain_hash`, `chain_hash`, `created_at`; UNIQUE `(investigation_id, previous_chain_hash)` & `(investigation_id, osint_result_id)` |
| 9 | `integrity_verification_records` | `evidence.py` | `id` (PK), `investigation_id` (FK `CASCADE`), `verified_by`, `verification_status` (CK `INTACT`/`TAMPER_DETECTED`/`CHAIN_BROKEN`/`VERIFICATION_ERROR`), `first_failed_evidence_id`, `verification_summary`, `verified_at_utc` |
| 10 | `correlation_runs` | `correlation.py` | `id` (PK), `investigation_id` (FK `CASCADE`), `initiated_by`, `status` (CK `COMPLETED`/`INSUFFICIENT_DATA`/`FAILED`), `evidence_count`, `relationships_found`, `warnings_found`, `summary`, `created_at` |
| 11 | `correlation_relationships` | `correlation.py` | `id` (PK), `run_id` (FK `CASCADE`), `investigation_id` (FK `CASCADE`), `relationship_key`, `rule_id`, `rule_name`, `source_evidence_ids` (JSON), `target_evidence_ids` (JSON), `source_indicator`, `target_indicator`, `matching_attributes` (JSON), `source_references` (JSON), `collection_timestamps` (JSON), `confidence` (CK `HIGH`/`MEDIUM`/`LOW`/`INSUFFICIENT_DATA`), `score_components` (JSON), `explanation`, `limitations`, `review_status` (CK `PENDING_REVIEW`/`CONFIRMED`/`DISMISSED_FALSE_LINK`/`NEEDS_CORROBORATION`), `reviewed_by`, `review_notes`, `reviewed_at`; UNIQUE `(investigation_id, relationship_key)` |
| 12 | `correlation_warnings` | `correlation.py` | `id` (PK), `run_id` (FK `CASCADE`), `investigation_id` (FK `CASCADE`), `relationship_id` (FK `CASCADE`, nullable), `warning_key`, `warning_type`, `severity` (CK `HIGH`/`MEDIUM`/`LOW`), `reason`, `affected_evidence_ids` (JSON), `recommended_review`, `status` (CK `OPEN`/`ACKNOWLEDGED`/`RESOLVED`); UNIQUE `(investigation_id, warning_key)` |
| 13 | `apk_analyses` | `apk_analysis.py` | `id` (PK), `investigation_id` (FK `CASCADE`), `uploaded_by`, `original_filename`, `stored_rel_path`, `file_size_bytes`, `sha256_hash`, `validation_status` (CK `VALID`/`INVALID`/`MALFORMED`), `package_name`, `version_name`, `version_code`, `min_sdk`, `target_sdk`, `declared_permissions`/`activities`/`services`/`receivers`/`providers`/`manifest_metadata`/`signing_certificates` (JSON), `analysis_summary`, `evidence_record_id` (FK `SET NULL`) |
| 14 | `apk_permission_findings` | `apk_analysis.py` | `id` (PK), `apk_analysis_id` (FK `CASCADE`), `investigation_id` (FK `CASCADE`), `permission_name`, `category`, `severity` (CK `HIGH`/`MEDIUM`/`LOW`/`INFO`), `rationale`, `limitation`, `created_at` |
| 15 | `apk_extracted_indicators` | `apk_analysis.py` | `id` (PK), `apk_analysis_id` (FK `CASCADE`), `investigation_id` (FK `CASCADE`), `indicator_type`, `original_value`, `normalized_value`, `validation_status`, `source_location`, `context_note`, `evidence_record_id` (FK `SET NULL`); UNIQUE `(apk_analysis_id, indicator_type, normalized_value)` |
| 16 | `investigation_reports` | `report.py` | `id` (PK), `investigation_id` (FK `CASCADE`), `created_by`, `title`, `status` (CK `DRAFT`/`FINALIZED`/`ARCHIVED`), `analyst_notes`, `report_data` (JSON), `generated_at_utc`, `updated_at` |
| 17 | `copilot_messages` | `copilot.py` | `id` (PK), `investigation_id` (FK `CASCADE`), `user_id`, `role` (CK `USER`/`ASSISTANT`), `content`, `mode` (CK `USER_PROMPT`/`RULE_BASED`/`AI_PROVIDER`/`INSUFFICIENT_DATA`/`FALLBACK`), `provider_name`, `ai_assisted_label`, `citations` (JSON), `uncertainty_notes` (JSON), `created_at` |

**Database Migration Status:** `MISSING`. No Alembic configuration (`alembic/` or `alembic` dependency) exists. Schema creation relies exclusively on `Base.metadata.create_all()` in `backend/app/db/init_db.py`, which cannot alter columns on existing tables safely in production.

---

## 4. Module-by-Module Audit (All 14 Modules)

| # | Sidebar Module | Status | Verified Reality vs UI Shell |
|---|---|---|---|
| 1 | **Overview** (`/`) | **PARTIAL** | Real `+ New Investigation` modal works (`createInvestigation`), **but** all KPI `StatCard`s, 3 Recharts charts, `TrustLegend`, and `Recent Investigations` table are hardcoded synthetic data from `frontend/src/data/demoDashboardData.js`. No live dashboard aggregation API exists. |
| 2 | **Investigations** (`/investigations`, `/investigations/:id`) | **IMPLEMENTED** | Full case CRUD (`POST`/`GET`/`PUT`/`DELETE` soft-archive), search/status filters, member assignment (`OWNER`/`EDITOR`/`VIEWER`) via `AddMemberModal.jsx`, associated identifiers list/delete, embedded Copilot, and RBAC guards. |
| 3 | **Identifier Analyzer** (`/analyzer`) | **IMPLEMENTED** | Detects/validates/normalizes all 7 identifier types (`EMAIL`, `DOMAIN`, `IP_ADDRESS`, `URL`, `USERNAME`, `PHONE_NUMBER`, `FILE_HASH`), handles ambiguity via `NEEDS_REVIEW` + candidate type buttons, saves deduplicated indicators to cases, rate-limited & audited. |
| 4 | **OSINT Lookup** (`/osint`) | **PARTIAL** | 9 passive connectors integrated with SSRF guard, timeouts, 4-worker concurrency, 300s dedup, and saving `SUCCESS`/`NO_MATCH` to Evidence Ledger. Missing `ExifTool`, `Maigret`, `SpiderFoot`, and `Auth-Key` config for `URLhaus`/`ThreatFox`. |
| 5 | **Correlation & Intelligence** (`/correlations`) | **PARTIAL** | 5 deterministic correlation rules + 7 false-link warning types + explainable score breakdown + review drawer work end-to-end. Lacks Blueprint v1.2 `Verified`/`Matching Indicator`/`Unverified Lead` engine labels, source reliability weighting, freshness scoring, semantic conflict detection, and mandatory `>=10`-char written review reason. |
| 6 | **Investigation Graph** (`/graph`) | **PARTIAL** | React Flow interactive graph (`IndicatorNode`, `CorrelationEdge`), 6 server filters + client warning toggle, node/edge traceability drawers, `Confirm Link` / `Reject False Link` actions, and preserved `DISMISSED_FALSE_LINK` edges. Lacks GraphML export and mandatory `>=10`-char review reason. |
| 7 | **Cross-Case Intelligence** (`/cross-case`) | **MISSING** (UI shell only) | `CrossCaseIntelligencePage.jsx` loads authorized case count via `listInvestigations` and shows an honest `"Not Yet Implemented"` status banner. Zero backend routes, models, or matching logic exist. |
| 8 | **Investigation Timeline** (`/timeline`) | **MISSING** (UI shell only) | `InvestigationTimelinePage.jsx` loads case selector and shows `"Timeline Engine Pending"` status banner. Zero backend timeline aggregation API or service exists. |
| 9 | **Evidence Ledger** (`/evidence`) | **PARTIAL** | SHA-256 content + chain hashing, uniqueness constraints, DB-level locking (`BEGIN IMMEDIATE` / `FOR UPDATE`), tamper/gap/trailing-delete verification, and JSON/CSV/PDF export work. Raw upstream OSINT responses are not retained, failed lookups (`ERROR`/`RATE_LIMITED`/`UNAVAILABLE`) cannot be preserved in ledger, and external checkpoint anchoring is `"Planned Engine"` UI-only. |
| 10 | **Investigation Quality** (`/quality`) | **MISSING** (UI shell only) | `InvestigationQualityPage.jsx` displays `"IQS Scoring Engine In Planned Development"` and planned dimensions. Zero IQS backend calculation, model, or endpoint exists. |
| 11 | **Reports** (`/reports`, `/investigations/:id/reports/:reportId`) | **PARTIAL** | Persisted 9-section reports (`DRAFT`/`FINALIZED`/`ARCHIVED`), editable analyst notes, UTC timestamps, PDF/JSON/CSV exports, CSV formula injection neutralization, failed OSINT results included, and Evidence hashes included. Missing `GraphML` export, embedded graph visual in PDF, dedicated `final_chain_hash` summary field in Section 9, and live Timeline/IQS sections. |
| 12 | **AI Copilot** (`/copilot`) | **PARTIAL** | Case-scoped context, prompt-injection scrubbing, regex citation verification, secret/attribution checks, `RuleBasedCopilotProvider` fallback + `openai`/`gemini`/`openai_compatible`, persistent chat history. Only validates `Evidence #`/`Correlation #`/`APK #`/`Warning #` (not `Finding ID`); rule-based mode lacks semantic conflicting-evidence comparison. |
| 13 | **APK & File Analysis** (`/apk-analysis`) | **PARTIAL** | Secure static `.apk` analysis (50 MB cap, `PK\x03\x04` magic, zip traversal + symlink rejection, 250 MB zip-bomb cap, binary AXML, X.509 cert parser, 21+ permission rules, 250-indicator cap, Evidence Ledger save, explicit OSINT pivot). Strictly `.apk`-only; general file analysis and `ExifTool` metadata extraction are missing. |
| 14 | **Settings** (`/settings`, `/profile`) | **PARTIAL** | Real `/api/health` + `/api/health/db` status check, authenticated user summary, and `ADMIN` user/role/audit management on `ProfilePage.jsx`. Settings preferences (`compactTables`, `showTrustLabels`, `reducedMotion`) are local React state only and do not persist across refreshes. |

---

## 5. Existing APIs and OSINT Integrations

### Registered Backend API Endpoints (`prefix /api` in `backend/app/main.py`)
- **Health:** `GET /api/health`, `GET /api/health/db`
- **Auth:** `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- **Users (ADMIN):** `GET /api/users`, `PATCH /api/users/{user_id}/role`, `PATCH /api/users/{user_id}/status`
- **Audit (ADMIN):** `GET /api/audit-logs`
- **Investigations & Case Scope:** `POST /api/investigations`, `GET /api/investigations`, `GET /api/investigations/{id}`, `PUT /api/investigations/{id}`, `DELETE /api/investigations/{id}`, `GET /api/investigations/{id}/available-users`, `POST /api/investigations/{id}/members`, `DELETE /api/investigations/{id}/members/{target_user_id}`, `GET /api/investigations/{id}/identifiers`, `DELETE /api/investigations/{id}/identifiers/{identifier_id}`, `GET /api/investigations/{id}/osint-lookups`
- **Identifiers:** `GET /api/identifiers/supported-types`, `POST /api/identifiers/detect`, `POST /api/identifiers/validate`
- **OSINT:** `GET /api/osint/sources`, `POST /api/osint/lookup`, `GET /api/osint/lookup/{lookup_id}`
- **Evidence Ledger:** `POST /api/investigations/{id}/evidence`, `GET /api/investigations/{id}/evidence`, `POST /api/investigations/{id}/evidence/verify`, `GET /api/investigations/{id}/evidence/verification-history`, `GET /api/investigations/{id}/evidence/export`, `GET /api/investigations/{id}/evidence/{evidence_id}`
- **Correlations & Graph:** `POST /api/investigations/{id}/correlations/run`, `GET /api/investigations/{id}/correlations`, `GET /api/investigations/{id}/correlations/warnings`, `GET /api/investigations/{id}/correlations/{correlation_id}`, `PATCH /api/investigations/{id}/correlations/{correlation_id}/review`, `GET /api/investigations/{id}/graph`
- **APK Analysis:** `POST /api/investigations/{id}/apk-analysis`, `GET /api/investigations/{id}/apk-analysis`, `GET /api/investigations/{id}/apk-analysis/{analysis_id}`, `GET /api/investigations/{id}/apk-analysis/{analysis_id}/indicators`, `POST /api/investigations/{id}/apk-analysis/{analysis_id}/evidence`
- **Reports:** `GET /api/reports`, `POST /api/investigations/{id}/reports`, `GET /api/investigations/{id}/reports`, `GET /api/investigations/{id}/reports/{report_id}`, `PATCH /api/investigations/{id}/reports/{report_id}`, `GET /api/investigations/{id}/reports/{report_id}/export`
- **AI Copilot:** `GET /api/investigations/{id}/copilot/status`, `POST /api/investigations/{id}/copilot/chat`, `GET /api/investigations/{id}/copilot/history`, `POST /api/investigations/{id}/copilot/summary`

### OSINT Integration Audit (12 Blueprint v1.2 Sources)
*Note: Automated pytest coverage mocks external HTTP/DNS transport (`tests/test_osint.py`); live outbound behavior depends on network availability and optional/upstream keys.*

| # | Integration | Implementation Status | Code / Config Details |
|---|---|---|---|
| 1 | **DNS** | **IMPLEMENTED** (live `dnspython`) | `dns_connector.py` queries `A`, `AAAA`, `MX`, `NS`, `TXT` for `DOMAIN` via system resolver (does not route through `ssrf_guard.py`). |
| 2 | **RDAP** | **IMPLEMENTED** (live HTTP) | `rdap_connector.py` calls `https://rdap.org/{domain\|ip}/{indicator}` with `allow_redirects=True` via `ssrf_guard.py`; strips registrant PII. |
| 3 | **crt.sh** | **IMPLEMENTED** (live HTTP) | `crtsh_connector.py` queries `https://crt.sh/?q={indicator}&output=json` for `DOMAIN` and deduplicates certs. |
| 4 | **GitHub** | **IMPLEMENTED** (live HTTP) | `github_connector.py` calls `https://api.github.com/search/repositories` (`GITHUB_TOKEN` optional). |
| 5 | **Shodan InternetDB** | **IMPLEMENTED** (live HTTP) | `shodan_connector.py` calls `https://internetdb.shodan.io/{ip}` for public `IP_ADDRESS`. |
| 6 | **URLhaus** | **PARTIAL** (live HTTP, missing key support) | `urlhaus_connector.py` posts to `https://urlhaus-api.abuse.ch/v1/...`, **no `Auth-Key` header or env config**; returns `UNAVAILABLE` on 401/403. |
| 7 | **ThreatFox** | **PARTIAL** (live HTTP, missing key support) | `threatfox_connector.py` posts to `https://threatfox-api.abuse.ch/api/v1/`, **no `Auth-Key` header or env config**; returns `UNAVAILABLE` on 401/403. |
| 8 | **AbuseIPDB** | **IMPLEMENTED** (optional key) | `abuseipdb_connector.py` queries `https://api.abuseipdb.com/api/v2/check` using `ABUSEIPDB_API_KEY`; degrades cleanly to `UNAVAILABLE` if unset. |
| 9 | **VirusTotal** | **IMPLEMENTED** (optional key) | `virustotal_connector.py` queries `https://www.virustotal.com/api/v3/...` using `VIRUSTOTAL_API_KEY`; degrades cleanly to `UNAVAILABLE` if unset. |
| 10 | **ExifTool** | **MISSING** | Zero files, wrappers, or dependencies in repository. |
| 11 | **Maigret** | **MISSING** | Zero files, wrappers, or dependencies in repository. |
| 12 | **SpiderFoot** | **MISSING** | Zero files, wrappers, or dependencies in repository. |

---

## 6. Test, Build & Verification Results

Executed during this audit session:

| Verification Check | Command | Result | Exact Details |
|---|---|---|---|
| **Backend Automated Test Suite** | `backend\.venv\Scripts\python.exe -m pytest -v` | **PASS** | **49 passed, 0 failed** in `100.02s` across all 9 test modules (`test_apk_analysis`, `test_auth_and_investigations`, `test_correlations`, `test_evidence_ledger`, `test_graph`, `test_health`, `test_identifiers`, `test_osint`, `test_reports_and_copilot`). 1 `StarletteDeprecationWarning` (`httpx` / `testclient`). *(Note: external OSINT & external AI provider calls are mocked in tests.)* |
| **Frontend Production Build** | `cd frontend && npm run build` | **PASS** | `vite build` (`v6.4.6`) succeeded in `1m 10s`, transforming **2,296 modules** cleanly (`dist/index.html`, CSS `58.58 kB`, JS `1,324.02 kB` with Vite >500 kB chunk warning). |
| **Database Migration Status** | Repository inspection | **MISSING** | No Alembic (`alembic/`) exists; relies solely on `Base.metadata.create_all()`. |
| **Auth, RBAC, Navigation & Responsiveness** | Code inspection + pre-audit Playwright browser run (prior session on same codebase) | **PASS** (UI nav & RBAC verified prior; no code changed since) | All 17 routes, 14 sidebar entries, 3 groups, `ADMIN`/`INVESTIGATOR`/`VIEWER` UI controls, and `390x844` mobile drawer verified with 0 HTTP 4xx/5xx API errors after login; 1 pre-existing React warning on `/graph` (`colorMode` prop). |

---

## 7. Security Gaps Identified

1. **No Encryption at Rest (`MISSING`):** `tracesutra.db` and `storage/apks/<case_id>/<sha256>.apk` are stored in plaintext on disk (`session.py`, `apk_service.py`). `cryptography>=44.0.0` is installed for X.509 cert parsing only, not DB/storage encryption.
2. **No Automated Data Retention Policy (`MISSING`):** Retained APKs (`APK_RETAIN_UPLOADED_FILES=true`), audit logs, OSINT lookup records, and archived cases have no TTL, scheduled purge, or legal-hold expiration mechanism.
3. **In-Memory Single-Process Rate Limiter (`PARTIAL`):** `SlidingWindowRateLimiter` (`core/rate_limit.py`) resets on worker restart, does not share state across multiple Uvicorn workers, and reads `request.client.host` directly without trusted proxy `X-Forwarded-For` handling.
4. **Stateless Non-Revocable JWT on Logout (`PARTIAL`):** `/api/auth/logout` deletes the cookie client-side and writes an audit log, but an extracted Bearer token remains valid until `ACCESS_TOKEN_EXPIRE_MINUTES` (`60m`).
5. **Lack of Mandatory Reason on Analyst Decisions (`PARTIAL`):** `PATCH /correlations/{id}/review` accepts `review_notes=None`, permitting analysts to confirm/reject edges with zero documented rationale.
6. **Failed OSINT Sources Blocked From Evidence Ledger (`PARTIAL`):** `evidence_service.py` rejects `ERROR`/`RATE_LIMITED`/`UNAVAILABLE` results with HTTP 400 rather than preserving negative/unavailable-source evidence artifacts in the ledger (though they remain visible in `osint_lookup_results` and Report Section 7).
7. **Raw Upstream OSINT Responses Discarded (`PARTIAL`):** `EvidenceRecord.normalized_data` stores sanitized normalized dictionaries rather than raw upstream API/DNS responses.
8. **Copilot `AI_PROVIDER` SSRF / Base URL Trust:** `AI_BASE_URL` is configured via backend env only (safe from end-user SSRF), though it bypasses `ssrf_guard.py`.
9. **APK `manifest_metadata` Secret-Key Stripping:** `_sanitize_evidence_data` scrubs secret-named keys when saved to Evidence Ledger, whereas `APKAnalysis.manifest_metadata` only strips control characters (`_clean_text`) on initial analysis save.

---

## 8. Blueprint v1.2 Compliance & Gap Analysis Matrix

| Feature | Current Status | Existing Files | Required Changes | Priority |
|---|---|---|---|---|
| **1. Overview Live Metrics (Replace Demo Data)** | `PARTIAL` | `frontend/src/pages/OverviewPage.jsx`, `frontend/src/data/demoDashboardData.js` | Add authenticated backend overview stats/activity endpoint scoped by user permissions; replace `demoDashboardData.js` static arrays with real DB metrics and recent cases. | **High** |
| **2. Evidence Confidence Engine — Labels (`Verified`, `Matching Indicator`, `Unverified Lead`)** | `PARTIAL` | `backend/app/models/enums.py`, `correlation_scoring.py`, `frontend/src/components/{ConfidenceBadge,TrustBadge,TrustLegend}.jsx` | Align or map backend confidence tiers cleanly to Blueprint v1.2 semantic labels (`Verified`, `Matching Indicator`, `Unverified Lead`) alongside score components without implying guilt/identity. | **High** |
| **3. Source Reliability & Freshness Weighting** | `MISSING` | `backend/app/services/correlation/{correlation_scoring,false_link_detector}.py`, `CorrelationWorkspacePage.jsx` | Add per-source reliability profile table/weights and continuous freshness decay scoring into `score_relationship()` and UI score breakdown. | **High** |
| **4. Conflicting Evidence Detection (Semantic)** | `MISSING` | `backend/app/services/correlation/false_link_detector.py`, `copilot_service.py` | Detect semantic conflicts (e.g., conflicting A/NS records, benign vs malicious verdicts across sources, status mismatches) in addition to 30-day temporal divergence. | **Medium** |
| **5. Mandatory Written Reason (>=10 chars) on Confirm/Reject** | `MISSING` | `backend/app/schemas/correlation.py`, `correlation_engine.py`, `GraphDetailDrawer.jsx`, `CorrelationDetailDrawer.jsx` | Enforce `min_length=10` on `review_notes` in `CorrelationReviewRequest` and prompt/validate >=10 chars in `GraphDetailDrawer.jsx` / `CorrelationDetailDrawer.jsx`; include reason in audit log `details`. | **High** |
| **6. Explainable Relationship Graph (Core + Confirm/Reject)** | `IMPLEMENTED` | `backend/app/services/graph_service.py`, `api/routes/graph.py`, `InvestigationGraphPage.jsx`, `GraphDetailDrawer.jsx`, `GraphFilterSidebar.jsx` | Keep React Flow + backend graph service; fix React `colorMode` DOM prop warning on `/graph` and wire mandatory >=10-char rationale modal for Confirm/Reject. | **Medium** |
| **7. GraphML Export** | `MISSING` | `backend/app/services/{graph_service,report_export_service}.py`, `api/routes/{graph,reports}.py` | Implement `.graphml` XML serialization endpoint for `InvestigationGraph` nodes, edges, confidence, and evidence references; add GraphML export button in Graph & Reports UI. | **Medium** |
| **8. Cross-Case Intelligence** | `MISSING` | `frontend/src/pages/CrossCaseIntelligencePage.jsx` (UI shell only) | Build backend cross-case matching service & API scoped strictly to investigations permitted to `current_user`, returning indicator overlap + exact evidence IDs without identity claims; wire to UI. | **High** |
| **9. Investigation Timeline** | `MISSING` | `frontend/src/pages/InvestigationTimelinePage.jsx` (UI shell only) | Build backend timeline aggregator merging UTC timestamps across Evidence, OSINT lookups, Analyst reviews, APK analyses, Verification runs, Reports, and Audit events; render chronological UI & integrate into Reports. | **High** |
| **10. Investigation Quality Score (IQS)** | `MISSING` | `frontend/src/pages/InvestigationQualityPage.jsx` (UI shell only) | Implement deterministic IQS scoring engine covering evidence coverage, source diversity, corroboration, integrity verification recency, unresolved/rejected links, and documentation completeness; wire to UI & Reports. | **High** |
| **11. Evidence Ledger — Raw Response Preservation** | `MISSING` | `backend/app/models/{evidence,osint_lookup}.py`, `osint_service.py`, `evidence_service.py` | Add sanitized `raw_response` (or bounded raw payload column/artifact hash) preservation on OSINT lookups and Evidence Ledger snapshots without breaking canonical `content_hash` for existing records. | **Medium** |
| **12. Evidence Ledger — Failed-Source Preservation** | `PARTIAL` | `backend/app/services/evidence_service.py`, `frontend/src/pages/OsintLookupPage.jsx` | Permit saving `ERROR`/`RATE_LIMITED`/`UNAVAILABLE` connector outcomes explicitly tagged as failed/unavailable source records (distinct from positive findings) so chain preserves negative evidence. | **Medium** |
| **13. Evidence Ledger — External / Offline Checkpoint Support** | `PARTIAL` | `backend/app/services/evidence_export_service.py`, `frontend/src/pages/EvidenceLedgerPage.jsx` | Add signed/verifiable checkpoint manifest export + offline verification endpoint/tool (and optional RFC-3161 / external witness anchor hook) rather than plain JSON download + `"Planned Engine"` banner. | **Medium** |
| **14. OSINT — 9 Existing Passive Connectors** | `IMPLEMENTED` / `PARTIAL` | `backend/app/services/osint/{dns,rdap,crtsh,github,shodan,urlhaus,threatfox,abuseipdb,virustotal}_connector.py`, `ssrf_guard.py` | Add optional `URLHAUS_AUTH_KEY` / `THREATFOX_AUTH_KEY` header support in `config.py` + connectors; enforce DNS resolver IP validation against SSRF edge cases. | **Medium** |
| **15. OSINT — ExifTool, Maigret & SpiderFoot** | `MISSING` | None (`requirements.txt`, `connector_registry.py`, `apk/`) | Integrate ExifTool metadata extractor (sandboxed/no-exec), optional CLI/API wrappers for Maigret (with strict ethical/no-private-attribution safeguards) and SpiderFoot if licensed/installed locally. | **Low–Medium** |
| **16. APK & General File Analysis + ExifTool** | `PARTIAL` | `backend/app/services/apk/*.py`, `api/routes/apk_analysis.py`, `ApkAnalysisPage.jsx` | Preserve static APK pipeline; extend `APK & File Analysis` to support non-APK safe file uploads (images/PDFs/docs) with hashing + ExifTool metadata extraction + sensitive GPS/device metadata redaction options. | **Medium** |
| **17. Reports — PDF Graph Visual & Final Chain Hash Summary** | `PARTIAL` | `backend/app/services/{report_service,report_export_service}.py`, `ReportPreviewPage.jsx` | Add explicit `final_chain_hash` field in Section 2/9 of `report_data` and PDF; embed rendered graph summary diagram/vector into ReportLab PDF; integrate Timeline and IQS sections once built. | **High** |
| **18. AI Copilot — Finding ID Citations & Conflict Reasoning** | `PARTIAL` | `backend/app/services/copilot/{copilot_service,context_builder,response_validator}.py`, `InvestigationCopilot.jsx` | Support `Finding #` / `Confidence` / `Timeline` / `IQS` citations alongside `Evidence #`/`Correlation #`/`APK #`/`Warning #`, and add dedicated conflicting-evidence intent/comparison logic in `RuleBasedCopilotProvider`. | **Medium** |
| **19. Database Migrations (Alembic)** | `MISSING` | `backend/app/db/{base,init_db,session}.py`, `backend/requirements.txt` | Initialize Alembic using existing `Base.metadata` and `NAMING_CONVENTION` so future model upgrades (`raw_response`, IQS, external checkpoints) migrate cleanly without recreating `tracesutra.db`. | **High** |
| **20. Security — Encryption at Rest, Retention, Distributed Rate Limit & Token Revocation** | `MISSING` / `PARTIAL` | `backend/app/db/session.py`, `core/{rate_limit,security}.py`, `config.py`, `api/routes/auth.py` | Document/add SQLCipher or encrypted volume guidance, configurable data retention/purge task, JWT `jti` revocation list on logout, and Redis-backed rate limiting for multi-worker deployments. | **Medium** |
| **21. Settings UI Persistence** | `PARTIAL` | `frontend/src/pages/SettingsPage.jsx` | Persist workspace preferences (`compactTables`, `showTrustLabels`, `reducedMotion`) via `localStorage` or user preference endpoint. | **Low** |

---

## 9. Exact Files Requiring Modifications (For Future Implementation)

- **Backend Config, DB & Core Security:**
  - `backend/requirements.txt` (Alembic, optional Redis/EXIF libraries if approved)
  - `backend/app/config.py`, `backend/.env.example`
  - `backend/app/db/session.py`, `backend/app/db/init_db.py` (+ new `backend/alembic/` once approved)
  - `backend/app/core/rate_limit.py`, `backend/app/core/security.py`, `backend/app/api/routes/auth.py`
- **Backend Models & Schemas:**
  - `backend/app/models/{enums,evidence,osint_lookup,correlation,apk_analysis,report}.py` (+ new models only for IQS / external checkpoints if persisted)
  - `backend/app/schemas/{correlation,evidence,graph,report,copilot,apk_analysis}.py` (+ overview, cross-case, timeline, IQS schemas)
- **Backend Services & Routes:**
  - `backend/app/services/osint/{urlhaus_connector,threatfox_connector,connector_registry}.py`
  - `backend/app/services/correlation/{correlation_scoring,false_link_detector,correlation_engine}.py`
  - `backend/app/services/{evidence_service,evidence_export_service,graph_service,report_service,report_export_service}.py`
  - `backend/app/services/copilot/{context_builder,copilot_service,response_validator,prompt_templates}.py`
  - `backend/app/services/apk/{apk_validator,apk_service}.py`
  - `backend/app/api/routes/{correlations,evidence,graph,reports,copilot,apk_analysis,investigations}.py`
- **Frontend Pages & Components:**
  - `frontend/src/pages/{OverviewPage,CrossCaseIntelligencePage,InvestigationTimelinePage,InvestigationQualityPage,CorrelationWorkspacePage,InvestigationGraphPage,EvidenceLedgerPage,ReportsPage,ReportPreviewPage,InvestigationCopilot,ApkAnalysisPage,SettingsPage}.jsx`
  - `frontend/src/components/{ConfidenceBadge,CorrelationDetailDrawer,EvidenceDetailDrawer}.jsx`, `frontend/src/components/graph/GraphDetailDrawer.jsx`
  - `frontend/src/services/{evidenceService,graphService,reportService,correlationService}.js`

---

## 10. Dependencies, Technical Risks & Recommended Implementation Plan

### Technical Risks & Constraints
1. **Schema Evolution Without Alembic:** Adding new columns (e.g., `raw_response`, `final_chain_hash`, IQS snapshots, `jti` blocklist) on existing `tracesutra.db` via `create_all()` alone will fail silently or cause `OperationalError`. **Alembic must be initialized before any schema changes.**
2. **Evidence Hash Backward Compatibility:** Changing `compute_content_hash()` canonical fields on existing `EvidenceRecord` rows would break verification for already-persisted evidence (`TAMPER_DETECTED`). Any new metadata fields (`raw_response`, failed-source tags) must be versioned or stored outside the v1 canonical hash input for legacy rows.
3. **External Tool Licensing & Sandbox Limits:** `ExifTool`, `Maigret`, and `SpiderFoot` require native binaries or large runtime environments and raise SSRF/privacy risks (especially username/person profiling in Maigret). They must remain strictly optional, isolated, and gated behind passive/authorized rules.
4. **Windows / Multi-Worker Locking:** In-memory rate limiting resets across workers; SQLite `BEGIN IMMEDIATE` works well locally, whereas production PostgreSQL deployments should pair Redis rate limiting with `SELECT ... FOR UPDATE`.
5. **UI Bundle Size:** Production `vite build` currently emits a `1,324.02 kB` main JS chunk (`@xyflow/react` + `recharts`); route-level lazy loading (`React.lazy`) can reduce initial load later without changing architecture.

### Recommended Phase-by-Phase Implementation Plan

- **Phase A — Foundation Hygiene, Migrations & Overview Live Metrics**
  1. Initialize Alembic baseline from current 17 ORM tables (`Base.metadata`).
  2. Replace `OverviewPage.jsx` demo metrics/charts/table with a permission-scoped `GET /api/overview` endpoint.
  3. Fix minor UI polish (`colorMode` warning in `/graph`, persistent `SettingsPage` local preferences).

- **Phase B — Evidence Confidence Engine & Mandatory Review Governance**
  1. Add `SourceReliabilityProfile` weights, continuous freshness decay, and semantic conflict detection in `correlation_scoring.py` & `false_link_detector.py`.
  2. Align Blueprint v1.2 confidence labels (`Verified`, `Matching Indicator`, `Unverified Lead`) clearly with evidence-support components.
  3. Enforce mandatory `>= 10`-character `review_notes` on Confirm/Reject (`PATCH /correlations/{id}/review`) across backend schema, audit log, `GraphDetailDrawer.jsx`, and `CorrelationDetailDrawer.jsx`.

- **Phase C — Evidence Ledger Hardening & GraphML Export**
  1. Add versioned `raw_response` preservation (bounded & sanitized) and allow explicit saving of failed/unavailable OSINT outcomes as negative-evidence records.
  2. Implement signed offline checkpoint manifests (`checkpoint.json` + standalone verification endpoint).
  3. Add `GraphML` export endpoint + UI download buttons in Graph and Reports.

- **Phase D — New Intelligence Engines (Cross-Case, Timeline, IQS)**
  1. Implement permission-scoped **Cross-Case Intelligence** backend service + API + wire to `CrossCaseIntelligencePage.jsx`.
  2. Implement **Investigation Timeline** UTC event aggregator + API + wire to `InvestigationTimelinePage.jsx`.
  3. Implement **Investigation Quality Score (IQS)** completeness/auditability engine + API + wire to `InvestigationQualityPage.jsx`.

- **Phase E — Reports Upgrade, Copilot Enhancement & Additional Integrations**
  1. Embed Timeline summary, IQS breakdown, `final_chain_hash` summary, and rendered graph visual into ReportLab PDF / `report_data`.
  2. Extend Copilot citation validation (`Finding #` / `Timeline` / `IQS`) and add explicit conflicting-evidence comparison reasoning in `RuleBasedCopilotProvider`.
  3. Add `URLHAUS_AUTH_KEY` / `THREATFOX_AUTH_KEY` support, extend File Analysis to non-APK files with ExifTool metadata extraction (with sensitive-field stripping), and evaluate optional `Maigret`/`SpiderFoot` connectors.

- **Phase F — Production Security Hardening**
  1. Add JWT `jti` revocation on logout, Redis-backed rate limiter option, automated retention/archival policy controls, and production encryption-at-rest deployment profile (PostgreSQL TLS/encrypted volume or SQLCipher).

---

**Audit complete. Waiting for user approval before modifying any code or starting the next phase.**
