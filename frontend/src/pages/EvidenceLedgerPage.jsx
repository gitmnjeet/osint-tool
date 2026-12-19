import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Database,
  ShieldCheck,
  Search,
  Copy,
  Check,
  Download,
  Eye,
  Loader2,
  AlertCircle,
  Info,
  History,
  Award,
  GitCompare,
  FileCode2,
  BookmarkCheck,
  Upload,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { IntegrityBadge } from "../components/IntegrityBadge";
import { ConfidenceBadge } from "../components/ConfidenceBadge";
import { LookupStatusBadge } from "../components/LookupStatusBadge";
import { EvidenceDetailDrawer } from "../components/EvidenceDetailDrawer";
import { RawResponseModal } from "../components/RawResponseModal";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";
import {
  acknowledgeEvidenceCheckpoint,
  createEvidenceCheckpoint,
  createEvidenceFromOsint,
  downloadEvidenceCheckpointJson,
  downloadEvidenceExport,
  getEvidenceRawResponse,
  getVerificationHistory,
  listEvidence,
  listEvidenceCheckpoints,
  listEvidenceLookupAttempts,
  verifyEvidenceIntegrity,
  verifyImportedCheckpoint,
} from "../services/evidenceService";
import { getOsintRawResponse } from "../services/osintService";
import { listInvestigationCorrelations } from "../services/correlationService";

const FAILED_OSINT_STATUSES = new Set([
  "ERROR",
  "RATE_LIMITED",
  "UNAVAILABLE",
  "TIMEOUT",
  "INVALID_RESPONSE",
]);

export function EvidenceLedgerPage() {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "";

  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState(initialCaseId);
  const [bootLoading, setBootLoading] = useState(true);

  const [evidenceItems, setEvidenceItems] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [lookupStatusFilter, setLookupStatusFilter] = useState("ALL");
  const [distinctSources, setDistinctSources] = useState([]);
  const [latestVerification, setLatestVerification] = useState(null);
  const [verificationHistory, setVerificationHistory] = useState([]);
  const [linkedCorrelations, setLinkedCorrelations] = useState([]);

  const [lookupAttempts, setLookupAttempts] = useState([]);
  const [attemptStatusFilter, setAttemptStatusFilter] = useState("ALL");
  const [savingAttemptId, setSavingAttemptId] = useState(null);

  const [checkpoints, setCheckpoints] = useState([]);
  const [checkpointMeta, setCheckpointMeta] = useState({
    current_final_chain_hash: "",
    current_evidence_count: 0,
    current_chain_status: "INTACT",
  });
  const [checkpointExtRef, setCheckpointExtRef] = useState("");
  const [checkpointNotes, setCheckpointNotes] = useState("");
  const [creatingCheckpoint, setCreatingCheckpoint] = useState(false);
  const [ackTargetId, setAckTargetId] = useState(null);
  const [ackExtRef, setAckExtRef] = useState("");
  const [ackSubmitting, setAckSubmitting] = useState(false);

  const [importJsonText, setImportJsonText] = useState("");
  const [verifyingCheckpoint, setVerifyingCheckpoint] = useState(false);
  const [checkpointCompareResult, setCheckpointCompareResult] = useState(null);

  const [rawModalState, setRawModalState] = useState({
    data: null,
    loading: false,
    error: "",
  });
  const [feedback, setFeedback] = useState("");

  const [loadingLedger, setLoadingLedger] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [exportingFormat, setExportingFormat] = useState("");
  const [selectedEvidence, setSelectedEvidence] = useState(null);
  const [copiedHashId, setCopiedHashId] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    const loadCases = async () => {
      setBootLoading(true);
      try {
        const res = await listInvestigations({ includeArchived: true });
        if (!cancelled) {
          const items = res.items || [];
          setInvestigations(items);
          if (!initialCaseId && items.length > 0) {
            const firstId = String(items[0].id);
            setSelectedInvestigationId(firstId);
          }
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "Unable to load investigations.");
        }
      } finally {
        if (!cancelled) setBootLoading(false);
      }
    };
    loadCases();
    return () => {
      cancelled = true;
    };
  }, [initialCaseId]);

  const loadLedger = useCallback(async () => {
    if (!selectedInvestigationId) {
      setEvidenceItems([]);
      setTotalCount(0);
      setVerificationHistory([]);
      setLatestVerification(null);
      setLinkedCorrelations([]);
      setLookupAttempts([]);
      setCheckpoints([]);
      return;
    }

    setLoadingLedger(true);
    setError("");
    try {
      const [ledgerRes, historyRes, corrRes, attemptsRes, cpRes] = await Promise.all([
        listEvidence(selectedInvestigationId, {
          page,
          pageSize: 15,
          search,
          sourceName: sourceFilter,
          evidenceType: typeFilter,
          lookupStatus: lookupStatusFilter,
        }),
        getVerificationHistory(selectedInvestigationId),
        listInvestigationCorrelations(selectedInvestigationId, {
          page: 1,
          pageSize: 50,
        }).catch(() => ({ items: [] })),
        listEvidenceLookupAttempts(selectedInvestigationId, {
          page: 1,
          pageSize: 15,
          lookupStatus: attemptStatusFilter,
        }).catch(() => ({ items: [] })),
        listEvidenceCheckpoints(selectedInvestigationId, {
          page: 1,
          pageSize: 20,
        }).catch(() => ({ items: [] })),
      ]);
      setEvidenceItems(ledgerRes.items || []);
      setTotalCount(ledgerRes.total || 0);
      setDistinctSources(ledgerRes.distinct_sources || []);
      setLatestVerification(ledgerRes.latest_verification || null);
      setVerificationHistory(historyRes.items || []);
      setLinkedCorrelations(corrRes.items || []);
      setLookupAttempts(attemptsRes.items || []);
      setCheckpoints(cpRes.items || []);
      if (cpRes.current_final_chain_hash) {
        setCheckpointMeta({
          current_final_chain_hash: cpRes.current_final_chain_hash,
          current_evidence_count: cpRes.current_evidence_count ?? 0,
          current_chain_status: cpRes.current_chain_status || "INTACT",
        });
      }
    } catch (err) {
      setError(err.message || "Unable to load evidence ledger.");
    } finally {
      setLoadingLedger(false);
    }
  }, [
    selectedInvestigationId,
    page,
    search,
    sourceFilter,
    typeFilter,
    lookupStatusFilter,
    attemptStatusFilter,
  ]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadLedger();
    }, 150);
    return () => clearTimeout(timer);
  }, [loadLedger]);

  const handleInvestigationChange = (newId) => {
    setSelectedInvestigationId(newId);
    setPage(1);
    setSourceFilter("ALL");
    setTypeFilter("ALL");
    setLookupStatusFilter("ALL");
    setAttemptStatusFilter("ALL");
    setCheckpointCompareResult(null);
    setFeedback("");
    setSearch("");
    if (newId) {
      setSearchParams({ investigationId: newId });
    } else {
      setSearchParams({});
    }
  };

  const handleInspectEvidenceRaw = async (evidenceRow) => {
    if (!selectedInvestigationId || !evidenceRow?.id) return;
    setRawModalState({ data: null, loading: true, error: "" });
    try {
      const raw = await getEvidenceRawResponse(selectedInvestigationId, evidenceRow.id);
      setRawModalState({ data: raw, loading: false, error: "" });
    } catch (err) {
      setRawModalState({
        data: null,
        loading: false,
        error: err.message || "Unable to load preserved original response.",
      });
    }
  };

  const handleInspectAttemptRaw = async (osintResultId) => {
    if (!osintResultId) return;
    setRawModalState({ data: null, loading: true, error: "" });
    try {
      const raw = await getOsintRawResponse(osintResultId);
      setRawModalState({ data: raw, loading: false, error: "" });
    } catch (err) {
      setRawModalState({
        data: null,
        loading: false,
        error: err.message || "Unable to load preserved original response.",
      });
    }
  };

  const handlePreserveFailedAttempt = async (osintResultId) => {
    if (!selectedInvestigationId || !osintResultId) return;
    setSavingAttemptId(osintResultId);
    setError("");
    setFeedback("");
    try {
      await createEvidenceFromOsint(selectedInvestigationId, osintResultId, true);
      setFeedback("Failed OSINT lookup attempt recorded in tamper-evident ledger.");
      await loadLedger();
    } catch (err) {
      setError(err.message || "Unable to record failed lookup attempt.");
    } finally {
      setSavingAttemptId(null);
    }
  };

  const handleCreateCheckpoint = async (e) => {
    e.preventDefault();
    if (!selectedInvestigationId) return;
    setCreatingCheckpoint(true);
    setError("");
    setFeedback("");
    try {
      const created = await createEvidenceCheckpoint(selectedInvestigationId, {
        externalReference: checkpointExtRef,
        notes: checkpointNotes,
      });
      setCheckpointExtRef("");
      setCheckpointNotes("");
      setFeedback(
        `Created checkpoint ${created.checkpoint_uid}. Export and store its JSON externally for independent tamper detection.`
      );
      await loadLedger();
    } catch (err) {
      setError(err.message || "Unable to create integrity checkpoint.");
    } finally {
      setCreatingCheckpoint(false);
    }
  };

  const handleAcknowledgeCheckpoint = async (checkpointId) => {
    if (!selectedInvestigationId || !ackExtRef.trim()) return;
    setAckSubmitting(true);
    setError("");
    setFeedback("");
    try {
      await acknowledgeEvidenceCheckpoint(selectedInvestigationId, checkpointId, {
        externalReference: ackExtRef,
      });
      setAckTargetId(null);
      setAckExtRef("");
      setFeedback("External checkpoint storage reference recorded without altering checkpoint hash.");
      await loadLedger();
    } catch (err) {
      setError(err.message || "Unable to record external acknowledgement.");
    } finally {
      setAckSubmitting(false);
    }
  };

  const handleVerifyImportedCheckpoint = async (e) => {
    e.preventDefault();
    if (!selectedInvestigationId || !importJsonText.trim()) return;
    setVerifyingCheckpoint(true);
    setError("");
    try {
      const parsed = JSON.parse(importJsonText);
      const payload = {
        checkpoint_format_version: parsed.checkpoint_format_version || "1.0",
        checkpoint_payload: parsed.checkpoint_payload || parsed,
        checkpoint_hash: parsed.checkpoint_hash || "",
      };
      const result = await verifyImportedCheckpoint(selectedInvestigationId, payload);
      setCheckpointCompareResult(result);
    } catch (err) {
      setError(err.message || "Invalid checkpoint JSON or comparison failed.");
    } finally {
      setVerifyingCheckpoint(false);
    }
  };

  const handleCheckpointFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setImportJsonText(text);
    } catch {
      setError("Could not read selected checkpoint JSON file.");
    }
  };

  const handleVerifyIntegrity = async () => {
    if (!selectedInvestigationId) return;
    setVerifying(true);
    setError("");
    try {
      const result = await verifyEvidenceIntegrity(selectedInvestigationId);
      setLatestVerification(result);
      await loadLedger();
    } catch (err) {
      setError(err.message || "Integrity verification failed.");
    } finally {
      setVerifying(false);
    }
  };

  const handleExport = async (format) => {
    if (!selectedInvestigationId) return;
    setExportingFormat(format);
    setError("");
    try {
      await downloadEvidenceExport(selectedInvestigationId, format);
    } catch (err) {
      setError(err.message || "Export failed.");
    } finally {
      setExportingFormat("");
    }
  };

  const handleCopyHash = async (hash, key) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHashId(key);
      setTimeout(() => setCopiedHashId(""), 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  const selectedInvestigation = investigations.find(
    (inv) => String(inv.id) === String(selectedInvestigationId)
  );
  const myMembership = selectedInvestigation?.members?.find(
    (m) => m.user_id === user?.id
  );
  const canEditCase =
    Boolean(selectedInvestigation) &&
    user?.role !== "VIEWER" &&
    (user?.role === "ADMIN" ||
      selectedInvestigation?.created_by === user?.id ||
      myMembership?.permission === "OWNER" ||
      myMembership?.permission === "EDITOR");

  const evidenceColumns = [
    {
      key: "id",
      label: "Evidence ID",
      render: (row) => (
        <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
          EV-{String(row.id).padStart(4, "0")}
        </span>
      ),
    },
    {
      key: "evidence_type",
      label: "Type / Source",
      render: (row) => (
        <div className="space-y-0.5">
          <div className="font-mono text-xs font-semibold text-[#F5F3F7]">
            {row.evidence_type}
          </div>
          <div className="text-[11px] text-[#96919F]">{row.source_name}</div>
        </div>
      ),
    },
    {
      key: "original_indicator",
      label: "Indicator",
      render: (row) => (
        <span className="font-mono text-xs text-[#F5F3F7] max-w-[180px] truncate block">
          {row.original_indicator}
        </span>
      ),
    },
    {
      key: "content_hash",
      label: "Content SHA-256",
      render: (row) => (
        <div className="flex items-center gap-1.5">
          <span className="font-mono text-[11px] text-[#96919F]">
            {row.content_hash.slice(0, 14)}…
          </span>
          <button
            type="button"
            onClick={() => handleCopyHash(row.content_hash, `ch-${row.id}`)}
            aria-label={`Copy content hash for EV-${row.id}`}
            className="rounded p-1 text-[#96919F] hover:bg-[#241D2B] hover:text-[#F5F3F7] cursor-pointer"
          >
            {copiedHashId === `ch-${row.id}` ? (
              <Check className="h-3.5 w-3.5 text-[#22C55E]" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      ),
    },
    {
      key: "chain_hash",
      label: "Chain SHA-256",
      render: (row) => (
        <div className="flex items-center gap-1.5">
          <span className="font-mono text-[11px] text-[#C4B5FD]">
            {row.chain_hash.slice(0, 14)}…
          </span>
          <button
            type="button"
            onClick={() => handleCopyHash(row.chain_hash, `lh-${row.id}`)}
            aria-label={`Copy chain hash for EV-${row.id}`}
            className="rounded p-1 text-[#96919F] hover:bg-[#241D2B] hover:text-[#F5F3F7] cursor-pointer"
          >
            {copiedHashId === `lh-${row.id}` ? (
              <Check className="h-3.5 w-3.5 text-[#22C55E]" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      ),
    },
    {
      key: "integrity_status",
      label: "Integrity / Telemetry",
      render: (row) => (
        <div className="flex flex-col gap-1">
          <IntegrityBadge status={row.integrity_status} />
          <div className="flex flex-wrap items-center gap-1">
            <LookupStatusBadge
              status={row.lookup_status}
              recordCategory={row.record_category}
            />
            {row.has_raw_response && (
              <span className="rounded border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 px-1.5 py-0.5 font-mono text-[10px] text-[#C4B5FD]">
                RAW
              </span>
            )}
          </div>
        </div>
      ),
    },
    {
      key: "collected_at_utc",
      label: "Collected UTC",
      render: (row) => (
        <span className="font-mono text-[11px] text-[#96919F]">
          {new Date(row.collected_at_utc).toISOString().slice(0, 19).replace("T", " ")}
        </span>
      ),
    },
    {
      key: "action",
      label: "Inspect",
      render: (row) => (
        <button
          type="button"
          onClick={() => setSelectedEvidence(row)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#303039] bg-[#241D2B]/70 px-3 py-1.5 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/50 cursor-pointer"
        >
          <Eye className="h-3.5 w-3.5" />
          <span>Details</span>
        </button>
      ),
    },
  ];

  const verificationColumns = [
    {
      key: "verification_status",
      label: "Status",
      render: (row) => <IntegrityBadge status={row.verification_status} />,
    },
    {
      key: "verification_summary",
      label: "Summary",
      render: (row) => (
        <span className="text-xs text-[#F5F3F7] max-w-md whitespace-normal block">
          {row.verification_summary}
        </span>
      ),
    },
    {
      key: "first_failed_evidence_id",
      label: "First Failed ID",
      render: (row) => (
        <span className="font-mono text-xs text-[#96919F]">
          {row.first_failed_evidence_id ? `EV-${row.first_failed_evidence_id}` : "—"}
        </span>
      ),
    },
    {
      key: "verifier",
      label: "Verified By",
      render: (row) => (
        <span className="text-xs text-[#96919F]">
          {row.verifier?.full_name || `User #${row.verified_by}`}
        </span>
      ),
    },
    {
      key: "verified_at_utc",
      label: "Verified UTC",
      render: (row) => (
        <span className="font-mono text-[11px] text-[#96919F]">
          {new Date(row.verified_at_utc).toISOString()}
        </span>
      ),
    },
  ];

  if (bootLoading) {
    return <LoadingState message="Loading evidence ledger workspace..." rows={4} />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Evidence Ledger"
        subtitle="Cryptographically hash-chained OSINT evidence records and integrity verification."
        badge="SHA-256 Chain"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {["json", "csv", "pdf"].map((fmt) => (
              <button
                key={fmt}
                type="button"
                disabled={!selectedInvestigationId || Boolean(exportingFormat)}
                onClick={() => handleExport(fmt)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#241D2B]/70 px-3 py-2 text-xs font-semibold uppercase text-[#F5F3F7] hover:border-[#8B5CF6]/50 disabled:opacity-50 cursor-pointer"
              >
                {exportingFormat === fmt ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-[#A855F7]" />
                ) : (
                  <Download className="h-3.5 w-3.5 text-[#A855F7]" />
                )}
                <span>{fmt}</span>
              </button>
            ))}

            <button
              type="button"
              disabled={!selectedInvestigationId || verifying}
              onClick={handleVerifyIntegrity}
              className="ts-btn-primary inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-[#F5F3F7] disabled:opacity-50 cursor-pointer"
            >
              {verifying ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ShieldCheck className="h-4 w-4" />
              )}
              <span>Verify Integrity</span>
            </button>
          </div>
        }
      />

      <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/30 bg-[#241D2B]/55 px-4 py-3 text-xs text-[#96919F]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
        <p>
          SHA-256 hash chaining makes unauthorized edits or missing records
          detectable when verified against a trusted checkpoint. It does not
          make underlying storage physically immutable.
        </p>
      </div>

      {/* Investigation Selector + Search/Filters */}
      <div className="ts-glass-card grid grid-cols-1 gap-3 rounded-2xl p-4 lg:grid-cols-12">
        <div className="lg:col-span-3">
          <select
            aria-label="Select Investigation"
            value={selectedInvestigationId}
            onChange={(e) => handleInvestigationChange(e.target.value)}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="">Select an investigation...</option>
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.case_reference} — {inv.case_title}
              </option>
            ))}
          </select>
        </div>

        <div className="relative lg:col-span-3">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
          <input
            type="search"
            aria-label="Search evidence"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search indicator, source, or SHA-256..."
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 pl-9 pr-4 text-xs text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none"
          />
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by source"
            value={sourceFilter}
            onChange={(e) => {
              setSourceFilter(e.target.value);
              setPage(1);
            }}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Sources</option>
            {distinctSources.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by evidence type"
            value={typeFilter}
            onChange={(e) => {
              setTypeFilter(e.target.value);
              setPage(1);
            }}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Types</option>
            <option value="DOMAIN">DOMAIN</option>
            <option value="IP_ADDRESS">IP_ADDRESS</option>
            <option value="URL">URL</option>
            <option value="FILE_HASH">FILE_HASH</option>
          </select>
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by lookup status"
            value={lookupStatusFilter}
            onChange={(e) => {
              setLookupStatusFilter(e.target.value);
              setPage(1);
            }}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Statuses</option>
            <option value="FAILED_ONLY">Failed Lookups Only</option>
            <option value="SUCCESS">SUCCESS</option>
            <option value="NO_MATCH">NO_MATCH</option>
            <option value="ERROR">ERROR</option>
            <option value="RATE_LIMITED">RATE_LIMITED</option>
            <option value="UNAVAILABLE">UNAVAILABLE</option>
            <option value="TIMEOUT">TIMEOUT</option>
            <option value="INVALID_RESPONSE">INVALID_RESPONSE</option>
            <option value="STATIC_ARTIFACT">STATIC_ARTIFACT</option>
          </select>
        </div>
      </div>

      {feedback && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-xl border border-[#22C55E]/40 bg-[#22C55E]/10 px-4 py-3 text-xs text-[#22C55E]"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
          <span>{error}</span>
        </div>
      )}

      {/* Evidence Statistics */}
      {selectedInvestigationId && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Evidence Records"
            value={String(totalCount)}
            caption={selectedInvestigation?.case_reference || "Selected case"}
            accent="purple"
            icon={Database}
            isDemo={false}
          />
          <StatCard
            title="Chain Status"
            value={latestVerification?.verification_status || "UNVERIFIED"}
            caption={
              latestVerification
                ? latestVerification.verification_summary
                : "Click Verify Integrity to run check"
            }
            accent="green"
            icon={ShieldCheck}
            isDemo={false}
          />
          <StatCard
            title="Distinct Sources"
            value={String(distinctSources.length)}
            caption="Connectors preserved in ledger"
            accent="magenta"
            icon={History}
            isDemo={false}
          />
          <StatCard
            title="Verification Runs"
            value={String(verificationHistory.length)}
            caption={
              latestVerification
                ? `Last: ${new Date(latestVerification.verified_at_utc).toLocaleTimeString()}`
                : "No runs recorded yet"
            }
            accent="pink"
            icon={ShieldCheck}
            isDemo={false}
          />
        </div>
      )}

      {!selectedInvestigationId ? (
        <EmptyState
          icon={Database}
          badge="Select Investigation"
          title="No investigation selected"
          description="Select an authorized investigation above to inspect its tamper-evident evidence chain, verify integrity, or export records."
        />
      ) : loadingLedger ? (
        <LoadingState message="Loading evidence ledger records..." rows={4} />
      ) : (
        <>
          <DataTable
            title="Evidence Chain Records"
            subtitle={`Hash-chained artifacts for ${
              selectedInvestigation?.case_reference || `Case #${selectedInvestigationId}`
            }`}
            badge={`${totalCount} Total`}
            columns={evidenceColumns}
            data={evidenceItems}
            rowKey="id"
            emptyState={
              <EmptyState
                icon={Database}
                badge="Empty Ledger"
                title="No evidence records preserved yet"
                description="Run a passive OSINT lookup on the OSINT Lookup page and save connector results to this investigation's tamper-evident ledger."
              />
            }
          />

          {totalCount > 15 && (
            <div className="flex items-center justify-between text-xs text-[#96919F]">
              <span>
                Page {page} of {Math.ceil(totalCount / 15)}
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded-lg border border-[#303039] bg-[#241D2B] px-3 py-1.5 text-[#F5F3F7] disabled:opacity-50 cursor-pointer"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= Math.ceil(totalCount / 15)}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded-lg border border-[#303039] bg-[#241D2B] px-3 py-1.5 text-[#F5F3F7] disabled:opacity-50 cursor-pointer"
                >
                  Next
                </button>
              </div>
            </div>
          )}

          <DataTable
            title="Integrity Verification History"
            subtitle="Recorded SHA-256 chain verification runs"
            badge={`${verificationHistory.length} Runs`}
            columns={verificationColumns}
            data={verificationHistory}
            rowKey="id"
            emptyState={
              <EmptyState
                icon={ShieldCheck}
                badge="No Runs"
                title="No integrity checks recorded yet"
                description="Click 'Verify Integrity' above to recalculate every content hash and chain link."
              />
            }
          />

          {/* Evidence-Linked Confidence & Review Audit Events */}
          <section className="ts-glass-card rounded-2xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <GitCompare className="h-5 w-5 text-[#A855F7]" />
                <div>
                  <h3 className="text-base font-semibold text-[#F5F3F7]">
                    Evidence-Linked Confidence &amp; Review Decisions
                  </h3>
                  <p className="text-xs text-[#96919F]">
                    Analyst confirmation/rejection governance events linked to original evidence hashes without modifying ledger records.
                  </p>
                </div>
              </div>
              <Link
                to={`/correlations?investigationId=${selectedInvestigationId}`}
                className="text-xs font-medium text-[#A855F7] hover:text-[#D946EF]"
              >
                Manage Reviews in Correlations →
              </Link>
            </div>

            {linkedCorrelations.length === 0 ? (
              <div className="rounded-xl border border-dashed border-[#303039] bg-[#08070C]/50 p-4 text-xs text-[#96919F]">
                No correlation confidence evaluations recorded for this case yet.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {linkedCorrelations.slice(0, 6).map((corr) => {
                  const citedIds = Array.from(
                    new Set([
                      ...(corr.source_evidence_ids || []),
                      ...(corr.target_evidence_ids || []),
                    ])
                  );
                  return (
                    <div
                      key={corr.id}
                      className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-4 space-y-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-[#C4B5FD]">
                          CORR-{String(corr.id).padStart(4, "0")} • {corr.rule_name}
                        </span>
                        <ConfidenceBadge
                          confidence={
                            corr.effective_confidence_label ||
                            corr.confidence_label ||
                            corr.confidence
                          }
                        />
                      </div>
                      <div className="text-[#F5F3F7] font-medium">
                        {corr.source_indicator} → {corr.target_indicator}
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {citedIds.map((evId) => (
                          <span
                            key={evId}
                            className="rounded border border-[#303039] bg-[#241D2B]/70 px-2 py-0.5 font-mono text-[10px] text-[#C4B5FD]"
                          >
                            EV-{String(evId).padStart(4, "0")}
                          </span>
                        ))}
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#96919F]">
                        <span>
                          Status:{" "}
                          <strong className="text-[#F5F3F7]">
                            {corr.review_status}
                          </strong>
                          {corr.reviewer?.full_name
                            ? ` by ${corr.reviewer.full_name}`
                            : ""}
                        </span>
                        {corr.reviewed_at && (
                          <span className="font-mono text-[10px]">
                            {new Date(corr.reviewed_at).toISOString()}
                          </span>
                        )}
                      </div>
                      {corr.review_notes && (
                        <div className="rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1.5 text-[11px] text-[#F5F3F7]">
                          Reason: {corr.review_notes}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* OSINT Lookup Attempts & Failed Telemetry History */}
          <section className="ts-glass-card rounded-2xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-[#F5F3F7]">
                  OSINT Lookup Attempts &amp; Original Response Telemetry
                </h3>
                <p className="text-xs text-[#96919F]">
                  Historical connector executions including unsuccessful attempts (non-corroborative telemetry; distinct from NO MATCH).
                </p>
              </div>
              <select
                aria-label="Filter lookup attempts by status"
                value={attemptStatusFilter}
                onChange={(e) => setAttemptStatusFilter(e.target.value)}
                className="h-9 rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              >
                <option value="ALL">All Attempts</option>
                <option value="FAILED_ONLY">Failed Lookups Only</option>
                <option value="SUCCESS">SUCCESS</option>
                <option value="NO_MATCH">NO_MATCH</option>
                <option value="ERROR">ERROR</option>
                <option value="RATE_LIMITED">RATE_LIMITED</option>
                <option value="UNAVAILABLE">UNAVAILABLE</option>
                <option value="TIMEOUT">TIMEOUT</option>
                <option value="INVALID_RESPONSE">INVALID_RESPONSE</option>
              </select>
            </div>

            {lookupAttempts.length === 0 ? (
              <div className="rounded-xl border border-dashed border-[#303039] bg-[#08070C]/50 p-4 text-xs text-[#96919F]">
                No OSINT lookup attempts match the selected filter in this case.
              </div>
            ) : (
              <div className="space-y-2.5">
                {lookupAttempts.map((att) => (
                  <div
                    key={att.osint_result_id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#303039] bg-[#08070C]/65 px-4 py-3 text-xs"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-semibold text-[#F5F3F7]">
                          {att.source_name}
                        </span>
                        <LookupStatusBadge status={att.lookup_status} />
                        <span className="font-mono text-[#C4B5FD]">
                          {att.identifier_type}: {att.indicator}
                        </span>
                        {att.evidence_record_id && (
                          <span className="rounded border border-[#22C55E]/40 bg-[#22C55E]/10 px-2 py-0.5 font-mono text-[10px] text-[#22C55E]">
                            EV-{String(att.evidence_record_id).padStart(4, "0")}
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-[#96919F]">
                        UTC: {new Date(att.collected_at_utc).toISOString()}
                        {att.raw_response_sha256
                          ? ` • Raw SHA-256: ${att.raw_response_sha256.slice(0, 14)}…`
                          : ""}
                        {att.error_message ? ` • ${att.error_message}` : ""}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {att.has_raw_response && (
                        <button
                          type="button"
                          onClick={() => handleInspectAttemptRaw(att.osint_result_id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1.5 text-[11px] font-medium text-[#C4B5FD] hover:border-[#8B5CF6] cursor-pointer"
                        >
                          <FileCode2 className="h-3.5 w-3.5 text-[#A855F7]" />
                          <span>View Raw</span>
                        </button>
                      )}
                      {canEditCase &&
                        !att.evidence_record_id &&
                        FAILED_OSINT_STATUSES.has(att.lookup_status) && (
                          <button
                            type="button"
                            disabled={savingAttemptId === att.osint_result_id}
                            onClick={() => handlePreserveFailedAttempt(att.osint_result_id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-[#F59E0B]/45 bg-[#F59E0B]/15 px-2.5 py-1.5 text-[11px] font-semibold text-[#F5B942] hover:bg-[#F59E0B]/25 disabled:opacity-50 cursor-pointer"
                          >
                            {savingAttemptId === att.osint_result_id ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <AlertTriangle className="h-3 w-3" />
                            )}
                            <span>Record Failed Attempt</span>
                          </button>
                        )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* External Integrity Checkpoint Workflow */}
          <section className="ts-glass-card rounded-2xl p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-[#A855F7]" />
                <div>
                  <h3 className="text-base font-semibold text-[#F5F3F7]">
                    External Integrity Checkpoints &amp; Verification
                  </h3>
                  <p className="text-xs text-[#96919F]">
                    Generate canonical SHA-256 chain checkpoints, export them externally, and verify imported snapshots against the live chain.
                  </p>
                </div>
              </div>
              <span className="rounded-full border border-[#22C55E]/40 bg-[#22C55E]/10 px-2.5 py-0.5 text-[10px] font-semibold text-[#22C55E]">
                Live Checkpoint Engine
              </span>
            </div>

            <div className="rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-3.5 text-[11px] leading-relaxed text-[#F5B942]">
              <strong>Honest Verification Boundary:</strong> Internal hash-chain verification detects single-row tampering, whereas a locally stored database checkpoint alone does not defend against a compromised database administrator. Export checkpoint JSON files to independent external/offline storage and re-import them here to detect database rewrites.
            </div>

            <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-4 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                  Current Final Evidence Chain Hash ({checkpointMeta.current_evidence_count} records)
                </span>
                <IntegrityBadge status={checkpointMeta.current_chain_status} />
              </div>
              <div className="break-all font-mono text-[11px] text-[#C4B5FD]">
                {checkpointMeta.current_final_chain_hash || "0".repeat(64)}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
              {/* Create Checkpoint */}
              <form
                onSubmit={handleCreateCheckpoint}
                className="rounded-xl border border-[#303039] bg-[#241D2B]/35 p-4 space-y-3 text-xs"
              >
                <div className="font-semibold text-[#F5F3F7]">
                  1. Create Canonical Integrity Checkpoint
                </div>
                <input
                  type="text"
                  value={checkpointExtRef}
                  onChange={(e) => setCheckpointExtRef(e.target.value)}
                  disabled={!canEditCase || creatingCheckpoint}
                  placeholder="Optional external storage ref (e.g., offline-worm-drive-01)"
                  className="h-9 w-full rounded-lg border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none disabled:opacity-50"
                />
                <input
                  type="text"
                  value={checkpointNotes}
                  onChange={(e) => setCheckpointNotes(e.target.value)}
                  disabled={!canEditCase || creatingCheckpoint}
                  placeholder="Optional checkpoint notes..."
                  className="h-9 w-full rounded-lg border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none disabled:opacity-50"
                />
                <button
                  type="submit"
                  disabled={!canEditCase || creatingCheckpoint}
                  className="ts-btn-primary inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-[#F5F3F7] disabled:opacity-50 cursor-pointer"
                >
                  {creatingCheckpoint ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <BookmarkCheck className="h-3.5 w-3.5" />
                  )}
                  <span>Create Integrity Checkpoint</span>
                </button>
              </form>

              {/* Import & Verify External Checkpoint */}
              <form
                onSubmit={handleVerifyImportedCheckpoint}
                className="rounded-xl border border-[#303039] bg-[#241D2B]/35 p-4 space-y-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#F5F3F7]">
                    2. Import &amp; Verify External Checkpoint JSON
                  </span>
                  <label className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-[11px] font-medium text-[#C4B5FD] hover:border-[#8B5CF6] cursor-pointer">
                    <Upload className="h-3 w-3" />
                    <span>Load .json</span>
                    <input
                      type="file"
                      accept=".json,application/json"
                      onChange={handleCheckpointFileUpload}
                      className="sr-only"
                    />
                  </label>
                </div>
                <textarea
                  rows={3}
                  value={importJsonText}
                  onChange={(e) => setImportJsonText(e.target.value)}
                  placeholder='Paste exported checkpoint JSON ({"checkpoint_payload": ..., "checkpoint_hash": "..."})'
                  className="w-full rounded-lg border border-[#303039] bg-[#08070C]/80 p-2.5 font-mono text-[11px] text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={!importJsonText.trim() || verifyingCheckpoint}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#8B5CF6]/50 bg-[#8B5CF6]/20 px-4 py-2 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/30 disabled:opacity-50 cursor-pointer"
                >
                  {verifyingCheckpoint ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ShieldCheck className="h-3.5 w-3.5 text-[#A855F7]" />
                  )}
                  <span>Verify Imported Checkpoint</span>
                </button>
              </form>
            </div>

            {checkpointCompareResult && (
              <div
                className={`rounded-xl border p-4 space-y-2 text-xs ${
                  checkpointCompareResult.comparison_status === "MATCHES"
                    ? "border-[#22C55E]/45 bg-[#22C55E]/10"
                    : checkpointCompareResult.comparison_status === "DIFFERS"
                      ? "border-[#F59E0B]/45 bg-[#F59E0B]/10"
                      : "border-[#EC4899]/45 bg-[#EC4899]/10"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#F5F3F7]">
                    Checkpoint Comparison Result:{" "}
                    <span className="font-mono">
                      {checkpointCompareResult.comparison_status}
                    </span>
                  </span>
                  <span className="font-mono text-[10px] text-[#96919F]">
                    Verified UTC:{" "}
                    {new Date(checkpointCompareResult.verified_at_utc).toISOString()}
                  </span>
                </div>
                <p className="text-[#F5F3F7]">{checkpointCompareResult.summary}</p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 font-mono text-[10px] text-[#96919F]">
                  <div>
                    Imported Final Hash:{" "}
                    {checkpointCompareResult.imported_final_chain_hash || "N/A"}
                  </div>
                  <div>
                    Current Final Hash: {checkpointCompareResult.current_final_chain_hash}
                  </div>
                </div>
              </div>
            )}

            {/* Checkpoint History */}
            <div className="space-y-2.5">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#96919F]">
                  Checkpoint History ({checkpoints.length})
                </h4>
                <Link
                  to={`/quality?investigationId=${selectedInvestigationId}`}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-[#A855F7] hover:text-[#D946EF]"
                >
                  <Award className="h-3.5 w-3.5" />
                  <span>View Investigation Quality →</span>
                </Link>
              </div>
              {checkpoints.length === 0 ? (
                <div className="rounded-xl border border-dashed border-[#303039] bg-[#08070C]/50 p-4 text-xs text-[#96919F]">
                  No checkpoints created yet for this investigation.
                </div>
              ) : (
                <div className="space-y-2">
                  {checkpoints.map((cp) => (
                    <div
                      key={cp.id}
                      className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3.5 space-y-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-[#C4B5FD]">
                            {cp.checkpoint_uid}
                          </span>
                          <span className="rounded border border-[#303039] bg-[#17151B] px-2 py-0.5 text-[10px] text-[#96919F]">
                            {cp.evidence_count} evidence record(s)
                          </span>
                          {cp.acknowledged_externally && (
                            <span className="rounded border border-[#22C55E]/40 bg-[#22C55E]/15 px-2 py-0.5 text-[10px] font-semibold text-[#22C55E]">
                              External Ref Recorded
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() =>
                              downloadEvidenceCheckpointJson(selectedInvestigationId, cp.id)
                            }
                            className="inline-flex items-center gap-1 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2.5 py-1 text-[11px] font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25 cursor-pointer"
                          >
                            <Download className="h-3 w-3 text-[#A855F7]" />
                            <span>Export JSON</span>
                          </button>
                          {canEditCase && (
                            <button
                              type="button"
                              onClick={() => {
                                setAckTargetId(ackTargetId === cp.id ? null : cp.id);
                                setAckExtRef(cp.external_reference || "");
                              }}
                              className="rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-[11px] text-[#C4B5FD] hover:border-[#8B5CF6] cursor-pointer"
                            >
                              Record External Ref
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="grid grid-cols-1 gap-1.5 font-mono text-[10px] text-[#96919F] md:grid-cols-2">
                        <div className="break-all">
                          Checkpoint Hash: {cp.checkpoint_hash}
                        </div>
                        <div className="break-all">
                          Final Chain Hash: {cp.final_chain_hash}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#96919F]">
                        <span>
                          UTC: {new Date(cp.created_at_utc).toISOString()}
                          {cp.external_reference
                            ? ` • External Ref: ${cp.external_reference}`
                            : ""}
                        </span>
                      </div>

                      {ackTargetId === cp.id && (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <input
                            type="text"
                            value={ackExtRef}
                            onChange={(e) => setAckExtRef(e.target.value)}
                            placeholder="External storage location / witness reference..."
                            className="h-8 flex-1 min-w-[200px] rounded-lg border border-[#303039] bg-[#17151B] px-2.5 text-xs text-[#F5F3F7]"
                          />
                          <button
                            type="button"
                            disabled={ackSubmitting || ackExtRef.trim().length < 3}
                            onClick={() => handleAcknowledgeCheckpoint(cp.id)}
                            className="rounded-lg bg-[#8B5CF6] px-3 py-1.5 text-[11px] font-semibold text-white disabled:opacity-50 cursor-pointer"
                          >
                            {ackSubmitting ? "Saving..." : "Save Reference"}
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </>
      )}

      <EvidenceDetailDrawer
        evidence={selectedEvidence}
        linkedCorrelations={
          selectedEvidence
            ? linkedCorrelations.filter((corr) => {
                const ids = new Set([
                  ...(corr.source_evidence_ids || []),
                  ...(corr.target_evidence_ids || []),
                ]);
                return ids.has(selectedEvidence.id);
              })
            : []
        }
        onInspectRawResponse={handleInspectEvidenceRaw}
        onClose={() => setSelectedEvidence(null)}
      />

      <RawResponseModal
        rawResponse={rawModalState.data}
        loading={rawModalState.loading}
        error={rawModalState.error}
        onClose={() => setRawModalState({ data: null, loading: false, error: "" })}
      />
    </div>
  );
}
