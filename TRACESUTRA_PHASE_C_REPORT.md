# TRACESUTRA — PHASE C COMPLETION REPORT
**Phase C: Evidence Ledger Hardening & GraphML Export**  
**Date:** 2026-12-19

---

## 1. Summary of Implementation

Phase C hardened the TraceSutra Evidence Ledger, passive OSINT telemetry capture, Investigation Graph exportability, external integrity checkpoint verification, and Investigation Report integrity summaries while preserving all Phase 1–10, Phase A, and Phase B features, legacy SHA-256 hashes, and strict case-level RBAC.

Key capabilities delivered:
1. **Raw OSINT Response Preservation:** Original upstream OSINT payloads (JSON, plain text/HTML, DNS record summaries) are captured separately from normalized data in `osint_raw_responses` with SHA-256 response digests, format/content-type/HTTP status metadata, configurable size bounding (`OSINT_RAW_RESPONSE_MAX_BYTES = 262144`), secret/token redaction, and non-overwriting duplicate lookup preservation.
2. **Failed OSINT Lookup Evidence Records:** Extended `OsintLookupStatus` with `TIMEOUT` and `INVALID_RESPONSE` alongside `SUCCESS`, `NO_MATCH`, `ERROR`, `RATE_LIMITED`, and `UNAVAILABLE`; preserved failed lookup attempts in `evidence_records` (`record_category = 'FAILED_LOOKUP'`) inside the SHA-256 hash chain with safe concise error descriptions; prevented failed lookups from creating correlations, entering graph nodes, or inflating confidence scores.
3. **GraphML Export & Phase B Graph UI Fixes:** Implemented XML-escaped `.graphml` export (`GET /api/investigations/{id}/graph/export/graphml`) preserving nodes, directed/correlated edges, confidence labels (`VERIFIED`, `MATCHING_INDICATOR`, `UNVERIFIED_LEAD`), rejected relationships (`DISMISSED_FALSE_LINK` / `is_rejected="true"`), and supporting evidence IDs. Fixed `@xyflow/react` v13 `forceColorMode="dark"` prop (eliminating React's `colorMode` DOM console warning) and offset parallel edge midpoint labels so stacked relationships never overlap.
4. **External Integrity Checkpoint Support:** Implemented canonical deterministic checkpoint snapshots (`evidence_checkpoints`) computed over the current final chain hash, JSON checkpoint export for external/offline storage, external reference acknowledgement without mutating checkpoint digests, and import-comparison verification reporting `MATCHES`, `DIFFERS`, or `CANNOT_VERIFY` while honestly stating that locally stored checkpoints alone cannot defend against a compromised DB administrator.
5. **Final Evidence Chain Hash in Reports:** Upgraded Section 9 (`integrity_and_limitations`) and `executive_summary` across compiled reports, JSON exports, PDF exports, and `ReportPreviewPage.jsx` to include `investigation_id`, `total_evidence_count`, `successful_lookup_count`, `failed_lookup_count`, `final_chain_hash`, `latest_checkpoint_hash`, `latest_checkpoint_timestamp_utc`, `chain_verification_status`, `checkpoint_verification_status`, `report_generated_at_utc`, and explicit verification vs. legal-admissibility boundaries (no BSA Section 63 or admissibility claims).

---

## 2. Deliverable Status Matrix

| Deliverable | Status | Verification Evidence |
|---|---|---|
| 1. Raw OSINT response preservation | **IMPLEMENTED** | `raw_response_service.py`, `osint_raw_responses`, unit/API tests, Browser QA `RawResponseModal` |
| 2. Failed OSINT lookup evidence records | **IMPLEMENTED** | `OsintLookupStatus`, `evidence_service.py`, correlation/graph exclusion guards, unit/API tests, Browser QA filter & records |
| 3. GraphML export + Phase B graph UI fixes | **IMPLEMENTED** | `graph_export_service.py`, `GET /graph/export/graphml`, XML parser test, live HTTP probe (`7641` bytes), Browser QA (`0` console warnings, separated parallel labels) |
| 4. External evidence integrity checkpoints | **IMPLEMENTED** | `evidence_checkpoints`, `evidence_checkpoint_service.py`, create/export/acknowledge/verify APIs & UI, unit/API tests, Browser QA (`MATCHES` & `CANNOT_VERIFY`) |
| 5. Final evidence chain hash in reports | **IMPLEMENTED** | `report_service.py`, `report_export_service.py`, `ReportPreviewPage.jsx`, JSON/PDF export tests, Browser QA (`RPT-1` & `RPT-2`) |

---

## 3. Files Created & Modified

### Backend
- **Created:**
  - `backend/alembic/versions/0003_phase_c_phase_c_ledger_hardening_checkpoints.py`
  - `backend/app/services/osint/raw_response_service.py`
  - `backend/app/services/graph_export_service.py`
  - `backend/app/services/evidence_checkpoint_service.py`
  - `backend/tests/test_phase_c_ledger_graphml_checkpoints.py`
- **Modified:**
  - `backend/app/config.py`
  - `backend/app/models/enums.py`
  - `backend/app/models/osint_lookup.py`
  - `backend/app/models/evidence.py`
  - `backend/app/models/__init__.py`
  - `backend/app/schemas/osint.py`
  - `backend/app/schemas/evidence.py`
  - `backend/app/services/osint/base_connector.py`
  - `backend/app/services/osint/dns_connector.py`
  - `backend/app/services/osint/rdap_connector.py`
  - `backend/app/services/osint/crtsh_connector.py`
  - `backend/app/services/osint/github_connector.py`
  - `backend/app/services/osint/shodan_connector.py`
  - `backend/app/services/osint/urlhaus_connector.py`
  - `backend/app/services/osint/threatfox_connector.py`
  - `backend/app/services/osint/abuseipdb_connector.py`
  - `backend/app/services/osint/virustotal_connector.py`
  - `backend/app/services/osint_service.py`
  - `backend/app/services/evidence_hash.py`
  - `backend/app/services/evidence_service.py`
  - `backend/app/services/evidence_export_service.py`
  - `backend/app/services/correlation/correlation_rules.py`
  - `backend/app/services/correlation/correlation_engine.py`
  - `backend/app/services/correlation/correlation_scoring.py`
  - `backend/app/services/correlation/source_reliability.py`
  - `backend/app/services/correlation/false_link_detector.py`
  - `backend/app/services/graph_service.py`
  - `backend/app/services/report_service.py`
  - `backend/app/services/report_export_service.py`
  - `backend/app/api/routes/osint.py`
  - `backend/app/api/routes/evidence.py`
  - `backend/app/api/routes/graph.py`

### Frontend
- **Created:**
  - `frontend/src/components/LookupStatusBadge.jsx`
  - `frontend/src/components/RawResponseModal.jsx`
- **Modified:**
  - `frontend/src/services/evidenceService.js`
  - `frontend/src/services/osintService.js`
  - `frontend/src/services/graphService.js`
  - `frontend/src/components/EvidenceDetailDrawer.jsx`
  - `frontend/src/pages/EvidenceLedgerPage.jsx`
  - `frontend/src/pages/OsintLookupPage.jsx`
  - `frontend/src/components/graph/CorrelationEdge.jsx`
  - `frontend/src/pages/InvestigationGraphPage.jsx`
  - `frontend/src/pages/ReportPreviewPage.jsx`

---

## 4. Database & Alembic Migration Details

- **Revision:** `0003_phase_c` (`down_revision = '0002_phase_b'`).
- **New Tables:**
  - `osint_raw_responses`: preserves sanitized bounded upstream body (`raw_body`), `response_sha256`, `response_format`, `content_type`, `http_status_code`, `original_byte_size`, `stored_byte_size`, `is_truncated`, `request_metadata`, `provider_name`, `connector_name`, `lookup_type`, `lookup_status`, `lookup_timestamp_utc`, `investigation_id`, `case_reference`.
  - `evidence_checkpoints`: stores immutable `checkpoint_uid`, `checkpoint_format_version`, `chain_tip_evidence_id`, `evidence_count`, `final_chain_hash`, canonical `checkpoint_payload`, `checkpoint_hash`, optional external storage reference & acknowledgement timestamp.
- **Altered Tables (SQLite batch-compatible):**
  - `osint_lookup_results`: updated `ck_osint_lookup_results_valid_osint_lookup_status` to allow `TIMEOUT` and `INVALID_RESPONSE`.
  - `evidence_records`: added `raw_response_id`, `raw_response_sha256`, `record_category`, `lookup_status` + check constraints without altering legacy canonical `content_hash` inputs so existing records remain `INTACT`.
- **Parity Verified:** `alembic current` -> `0003_phase_c (head)` and `alembic check` -> `No new upgrade operations detected.` on `backend/tracesutra.db`; upgrade/downgrade cycle passed in `test_alembic_phase_c_upgrade_and_downgrade_isolated`.

---

## 5. New & Extended API Endpoints

- `GET /api/osint/results/{result_id}/raw-response` — Retrieve sanitized preserved original OSINT response (case/owner RBAC + audit log `VIEW_RAW_OSINT_RESPONSE`).
- `GET /api/investigations/{investigation_id}/evidence/{evidence_id}/raw-response` — Retrieve original response linked to an evidence record (`VIEW_EVIDENCE_RAW_RESPONSE`).
- `GET /api/investigations/{investigation_id}/evidence/lookup-attempts` — Paginated OSINT lookup attempt history with `lookup_status`, `source_name`, and `search` filters.
- `GET /api/investigations/{investigation_id}/evidence` — Extended with `lookup_status` (including `FAILED_ONLY`) and `record_category` filters.
- `POST /api/investigations/{investigation_id}/evidence` — Added opt-in `allow_failed_lookup` boolean (default `false` preserves `400 CANNOT_SAVE_FAILED_LOOKUP` guard).
- `POST /api/investigations/{investigation_id}/evidence/checkpoints` — Create canonical checkpoint snapshot (`ADMIN` / edit `INVESTIGATOR`, `CREATE_EVIDENCE_CHECKPOINT`).
- `GET /api/investigations/{investigation_id}/evidence/checkpoints` — Paginated checkpoint history + live chain tip metadata.
- `GET /api/investigations/{investigation_id}/evidence/checkpoints/{checkpoint_id}/export` — Download canonical checkpoint JSON (`EXPORT_EVIDENCE_CHECKPOINT`).
- `POST /api/investigations/{investigation_id}/evidence/checkpoints/{checkpoint_id}/acknowledge` — Record external storage reference without altering checkpoint hash (`ACKNOWLEDGE_EXTERNAL_CHECKPOINT`).
- `POST /api/investigations/{investigation_id}/evidence/checkpoints/verify` — Import and verify external checkpoint JSON (`MATCHES` / `DIFFERS` / `CANNOT_VERIFY`, `VERIFY_EXTERNAL_CHECKPOINT`).
- `GET /api/investigations/{investigation_id}/graph/export/graphml` — Export filtered investigation graph as XML-escaped `.graphml` (`EXPORT_GRAPHML`).

---

## 6. Security Measures Verified

- **Secret & Credential Redaction:** `raw_response_service.py` strips configured API keys (`GITHUB_TOKEN`, `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `SECRET_KEY`, `AI_API_KEY`), `Bearer` tokens, and credential keys before persisting raw payloads or request metadata.
- **Untrusted Content & Safe XML:** Raw HTML/text payloads render as escaped text in React `<pre>` blocks (never executed); GraphML generation strips prohibited XML 1.0 control characters and escapes all XML entities via `xml.etree.ElementTree`.
- **SSRF Protection:** Preserved existing `ssrf_guard.py` HTTPS/allowlist/DNS-resolution checks untouched.
- **Negative Telemetry Safeguard:** Failed lookups cannot create correlation edges, enter graph nodes, or raise confidence tiers.
- **Hash Backward Compatibility:** Existing `EvidenceRecord.content_hash` and `chain_hash` formulas remain untouched so all existing records continue to verify `INTACT`.

---

## 7. Automated Test, Build & Browser QA Results

- **Backend `pytest -v`:** **59 passed, 0 failed, 0 skipped** (`27.52s`, 1 existing `StarletteDeprecationWarning`) — includes 55 existing tests + 4 comprehensive Phase C test suites in `backend/tests/test_phase_c_ledger_graphml_checkpoints.py`.
- **Alembic Verification:** `0003_phase_c (head)` and `No new upgrade operations detected.` on `backend/tracesutra.db`.
- **Frontend Production Build (`npm run build`):** Passed cleanly (`2299` modules transformed in `27.08s`).
- **Live GraphML Export Probe (`http://127.0.0.1:8000`):** HTTP `200`, `7641` bytes, `xml.etree.ElementTree.fromstring()` parsed `2` nodes and `2` edges.
- **Browser E2E QA (`http://127.0.0.1:5174/` on isolated `qa_phase_c.db`):**
  1. Admin login (`qa-admin@example.com`), Overview, `/investigations`, and logout passed.
  2. Investigator case isolation passed (`qa-outsider@example.com` saw 0 cases and got HTTP `403` on `/investigations/1`; `qa-inv@example.com` accessed `CASE-PHASE-C-QA`).
  3. Evidence Ledger failed lookup records (`TIMEOUT`, `INVALID_RESPONSE`), status filters (`Failed Lookups Only`, `INVALID_RESPONSE`, `ALL`), `RawResponseModal` JSON/HTML-as-text viewer, and Lookup Attempts history passed.
  4. Checkpoint creation (`chk-1-0b4cf85fdace4088`), JSON export (`1100` bytes), valid import verification (`MATCHES`), and tampered payload verification (`CANNOT_VERIFY`) passed.
  5. Investigation Graph `/graph` rendered **0 console errors/warnings** (`colorMode` warning resolved), non-overlapping separated parallel edge labels (`box1 y=472.0`, `box2 y=548.0`), and triggered GraphML download (`HTTP 200`, `7641` bytes).
  6. Report Section 9 rendered `investigation_id`, `total_evidence_count`, `successful_lookup_count` / `failed_lookup_count`, `final_chain_hash`, `latest_checkpoint_hash`, `checkpoint_verification_status`, UTC timestamps, and verification distinction notice across pre-checkpoint (`RPT-1`) and post-checkpoint (`RPT-2`) snapshots.
  7. Mobile (`390x844`) responsive layouts passed with zero horizontal overflow across `/evidence`, `/graph`, `/reports`, and `/investigations/1/reports/1`.

---

## 8. Known Limitations

1. **External Storage Responsibility:** Locally created checkpoints inside SQLite do not defend against a compromised database administrator unless exported to independent external/offline storage and later re-imported for comparison. No third-party notary or RFC-3161 service is fabricated.
2. **Browser Sandbox Download Readback:** During Playwright browser QA, the browser worker sandbox returned `null` for `download.path()`, so raw `.graphml` XML tag inspection was verified via direct authenticated HTTP `GET /api/investigations/1/graph/export/graphml` + `ET.fromstring()` in addition to `test_graphml_export_checkpoints_and_report_integrity_section`.
3. **Minor Pre-existing Desktop `/reports` Header Layout:** On desktop `1440x900`, when viewing `/reports?investigationId=1` with 5 header action controls in `ReportsPage.jsx`, the case filter selector slightly crowds the header action row; left untouched per Phase C scope (`do not modify unrelated modules`).

---

**Phase C is complete and verified. Stopping and awaiting your approval before starting Phase D.**
