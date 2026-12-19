import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  Smartphone,
  Upload,
  ShieldAlert,
  Copy,
  Check,
  Database,
  Radar,
  GitCompare,
  Share2,
  FileCode2,
  KeyRound,
  AlertTriangle,
  AlertCircle,
  CheckCircle2,
  Loader2,
  Search,
  Lock,
  ExternalLink,
} from "lucide-react";

import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";
import {
  getApkAnalysisDetail,
  listApkAnalyses,
  saveApkEvidence,
  uploadAndAnalyzeApk,
} from "../services/apkService";

const SEVERITY_BADGES = {
  HIGH: "border-[#EC4899]/45 bg-[#EC4899]/15 text-[#EC4899]",
  MEDIUM: "border-[#F59E0B]/45 bg-[#F59E0B]/15 text-[#F5B942]",
  LOW: "border-[#8B5CF6]/45 bg-[#8B5CF6]/15 text-[#C4B5FD]",
  INFO: "border-[#303039] bg-[#241D2B] text-[#96919F]",
};

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ApkAnalysisPage() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "";

  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState(initialCaseId);
  const [bootLoading, setBootLoading] = useState(true);

  const [analysesList, setAnalysesList] = useState([]);
  const [activeDetail, setActiveDetail] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [clientValidationError, setClientValidationError] = useState("");

  const [indicatorFilter, setIndicatorFilter] = useState("ALL");
  const [indicatorSearch, setIndicatorSearch] = useState("");
  const [activeComponentTab, setActiveComponentTab] = useState("activities");
  const [savingKey, setSavingKey] = useState("");
  const [copiedSha, setCopiedSha] = useState(false);

  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");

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
            setSelectedInvestigationId(String(items[0].id));
          }
        }
      } catch (err) {
        if (!cancelled) setError(err?.message || "Failed to load investigations.");
      } finally {
        if (!cancelled) setBootLoading(false);
      }
    };
    loadCases();
    return () => {
      cancelled = true;
    };
  }, [initialCaseId]);

  const loadInvestigationApks = useCallback(async (caseId, selectId = null) => {
    if (!caseId) {
      setAnalysesList([]);
      setActiveDetail(null);
      return;
    }
    setLoadingDetail(true);
    setError("");
    try {
      const res = await listApkAnalyses(caseId, { page: 1, pageSize: 25 });
      const items = res.items || [];
      setAnalysesList(items);
      const targetId = selectId || items[0]?.id;
      if (targetId) {
        const detail = await getApkAnalysisDetail(caseId, targetId);
        setActiveDetail(detail);
      } else {
        setActiveDetail(null);
      }
    } catch (err) {
      setError(err?.message || "Failed to load APK analyses.");
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  useEffect(() => {
    loadInvestigationApks(selectedInvestigationId);
  }, [selectedInvestigationId, loadInvestigationApks]);

  const handleInvestigationChange = (nextId) => {
    setSelectedInvestigationId(nextId);
    setSelectedFile(null);
    setClientValidationError("");
    setFeedback("");
    if (nextId) {
      setSearchParams({ investigationId: nextId });
    } else {
      setSearchParams({});
    }
  };

  const handleSelectFile = (file) => {
    setClientValidationError("");
    setError("");
    if (!file) {
      setSelectedFile(null);
      return;
    }
    if (!file.name.toLowerCase().endsWith(".apk")) {
      setSelectedFile(null);
      setClientValidationError("Invalid file extension: only .apk archives are permitted.");
      return;
    }
    if (file.size === 0) {
      setSelectedFile(null);
      setClientValidationError("Selected APK file is empty (0 bytes).");
      return;
    }
    setSelectedFile(file);
  };

  const handleUploadAnalyze = async (e) => {
    e.preventDefault();
    if (!selectedInvestigationId || !selectedFile || !canEditCase) return;
    setUploading(true);
    setError("");
    setFeedback("");
    try {
      const detail = await uploadAndAnalyzeApk(selectedInvestigationId, selectedFile);
      setActiveDetail(detail);
      setSelectedFile(null);
      setFeedback(
        `Static analysis completed for ${detail.original_filename} (SHA-256: ${detail.sha256_hash.slice(
          0,
          12
        )}...).`
      );
      await loadInvestigationApks(selectedInvestigationId, detail.id);
    } catch (err) {
      setError(err?.message || "Static APK analysis failed.");
    } finally {
      setUploading(false);
    }
  };

  const handleSelectAnalysis = async (analysisId) => {
    if (!selectedInvestigationId || !analysisId) return;
    setLoadingDetail(true);
    setError("");
    try {
      const detail = await getApkAnalysisDetail(selectedInvestigationId, analysisId);
      setActiveDetail(detail);
    } catch (err) {
      setError(err?.message || "Failed to load APK analysis detail.");
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleSaveEvidence = async (target, indicatorId = null) => {
    if (!selectedInvestigationId || !activeDetail || !canEditCase) return;
    const key = target === "METADATA" ? "METADATA" : `IND-${indicatorId}`;
    setSavingKey(key);
    setError("");
    setFeedback("");
    try {
      const saved = await saveApkEvidence(selectedInvestigationId, activeDetail.id, {
        target,
        indicatorId,
      });
      setFeedback(
        `Preserved to Evidence Ledger as #${saved.id} (source: ${saved.source_name}).`
      );
      const refreshed = await getApkAnalysisDetail(selectedInvestigationId, activeDetail.id);
      setActiveDetail(refreshed);
    } catch (err) {
      setError(err?.message || "Could not save artifact to Evidence Ledger.");
    } finally {
      setSavingKey("");
    }
  };

  const handleCopySha = async () => {
    if (!activeDetail?.sha256_hash) return;
    try {
      await navigator.clipboard.writeText(activeDetail.sha256_hash);
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleInvestigateIndicator = (ind) => {
    const params = new URLSearchParams({
      investigationId: String(selectedInvestigationId),
      type: ind.indicator_type,
      value: ind.normalized_value,
    });
    navigate(`/osint?${params.toString()}`);
  };

  if (bootLoading) {
    return <LoadingState message="Loading APK static analysis workspace..." />;
  }

  const filteredIndicators = (activeDetail?.extracted_indicators || []).filter((ind) => {
    if (indicatorFilter !== "ALL" && ind.indicator_type !== indicatorFilter) {
      return false;
    }
    if (indicatorSearch.trim()) {
      const q = indicatorSearch.trim().toLowerCase();
      return (
        ind.normalized_value.toLowerCase().includes(q) ||
        ind.original_value.toLowerCase().includes(q) ||
        ind.source_location.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const componentLists = {
    activities: activeDetail?.activities || [],
    services: activeDetail?.services || [],
    receivers: activeDetail?.receivers || [],
    providers: activeDetail?.providers || [],
  };

  const permissionColumns = [
    {
      key: "permission_name",
      label: "Permission Name",
      render: (row) => (
        <span className="font-mono text-xs text-[#F5F3F7]">{row.permission_name}</span>
      ),
    },
    {
      key: "category",
      label: "Category",
      render: (row) => (
        <span className="rounded-lg border border-[#303039] bg-[#241D2B]/70 px-2 py-0.5 text-[11px] text-[#C4B5FD]">
          {row.category}
        </span>
      ),
    },
    {
      key: "severity",
      label: "Attention Level",
      render: (row) => (
        <span
          className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
            SEVERITY_BADGES[row.severity] || SEVERITY_BADGES.INFO
          }`}
        >
          {row.severity}
        </span>
      ),
    },
    {
      key: "rationale",
      label: "Why It Requires Attention & Static Limitation",
      cellClassName: "whitespace-normal min-w-[280px]",
      render: (row) => (
        <div className="space-y-1 text-xs">
          <p className="text-[#F5F3F7]">{row.rationale}</p>
          <p className="text-[11px] text-[#96919F]">{row.limitation}</p>
        </div>
      ),
    },
  ];

  const indicatorColumns = [
    {
      key: "indicator_type",
      label: "Type",
      render: (row) => (
        <span className="rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[#C4B5FD]">
          {row.indicator_type}
        </span>
      ),
    },
    {
      key: "normalized_value",
      label: "Normalized Technical Indicator",
      render: (row) => (
        <div className="space-y-0.5">
          <div className="break-all font-mono text-xs font-semibold text-[#F5F3F7]">
            {row.normalized_value}
          </div>
          {row.original_value !== row.normalized_value && (
            <div className="break-all font-mono text-[10px] text-[#96919F]">
              Raw: {row.original_value}
            </div>
          )}
        </div>
      ),
    },
    {
      key: "source_location",
      label: "Static Source & Status",
      render: (row) => (
        <div className="space-y-1 text-[11px]">
          <div className="font-medium text-[#F5F3F7]">{row.source_location}</div>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="rounded border border-[#303039] bg-[#241D2B] px-1.5 py-0.5 text-[10px] text-[#96919F]">
              Unverified Lead · {row.validation_status}
            </span>
          </div>
        </div>
      ),
    },
    {
      key: "actions",
      label: "Evidence & Pivot",
      render: (row) => (
        <div className="flex flex-wrap items-center gap-2">
          {row.evidence_record_id ? (
            <Link
              to={`/evidence?investigationId=${selectedInvestigationId}`}
              className="inline-flex items-center gap-1 rounded-lg border border-[#22C55E]/40 bg-[#22C55E]/15 px-2.5 py-1 text-[11px] font-semibold text-[#22C55E]"
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>Evidence #{row.evidence_record_id}</span>
            </Link>
          ) : canEditCase ? (
            <button
              type="button"
              disabled={savingKey === `IND-${row.id}`}
              onClick={() => handleSaveEvidence("INDICATOR", row.id)}
              className="inline-flex items-center gap-1 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2.5 py-1 text-[11px] font-semibold text-[#F5F3F7] transition hover:bg-[#8B5CF6]/25 disabled:opacity-60"
            >
              <Database className="h-3.5 w-3.5 text-[#A855F7]" />
              <span>
                {savingKey === `IND-${row.id}` ? "Saving..." : "Save as Evidence"}
              </span>
            </button>
          ) : (
            <span className="text-[11px] text-[#96919F]">Read-only</span>
          )}

          <button
            type="button"
            onClick={() => handleInvestigateIndicator(row)}
            className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#241D2B] px-2.5 py-1 text-[11px] font-semibold text-[#F5F3F7] transition hover:border-[#D946EF]/60"
          >
            <Radar className="h-3.5 w-3.5 text-[#D946EF]" />
            <span>Investigate</span>
          </button>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="APK & File Analysis"
        subtitle="Inspect Android APK manifests, certificates, permissions, and infrastructure strings statically without executing packages."
        badge="Static Only"
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            <select
              aria-label="Select investigation"
              value={selectedInvestigationId}
              onChange={(e) => handleInvestigationChange(e.target.value)}
              className="min-h-[40px] min-w-[220px] rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
            >
              {investigations.length === 0 && (
                <option value="">No authorized cases</option>
              )}
              {investigations.map((inv) => (
                <option key={inv.id} value={String(inv.id)}>
                  {inv.case_reference} — {inv.case_title}
                </option>
              ))}
            </select>

            {selectedInvestigationId && (
              <div className="flex flex-wrap items-center gap-2">
                <Link
                  to={`/evidence?investigationId=${selectedInvestigationId}`}
                  className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3 py-1.5 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]"
                >
                  <Database className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>Evidence Ledger</span>
                </Link>
                <Link
                  to={`/correlations?investigationId=${selectedInvestigationId}`}
                  className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3 py-1.5 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]"
                >
                  <GitCompare className="h-3.5 w-3.5 text-[#D946EF]" />
                  <span>Correlation &amp; Intelligence</span>
                </Link>
                <Link
                  to={`/graph?investigationId=${selectedInvestigationId}`}
                  className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3 py-1.5 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]"
                >
                  <Share2 className="h-3.5 w-3.5 text-[#EC4899]" />
                  <span>Graph</span>
                </Link>
              </div>
            )}
          </div>
        }
      />

      {/* Safety & Static-Only Guardrail */}
      <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/30 bg-[#241D2B]/65 px-4 py-3 text-xs text-[#96919F]">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
        <p className="leading-relaxed">
          <strong className="text-[#F5F3F7]">Static Inspection Safeguard:</strong>{" "}
          Uploaded APKs are validated by extension, binary signature, and ZIP
          integrity outside public web directories. Files are never installed or
          executed, and extracted domains/URLs/IPs are never contacted unless an
          analyst explicitly pivots to an OSINT lookup.
        </p>
      </div>

      {error && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]">
          <AlertCircle className="h-4 w-4 shrink-0 text-[#EC4899]" />
          <span>{error}</span>
        </div>
      )}
      {feedback && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-[#22C55E]/40 bg-[#22C55E]/10 px-4 py-3 text-xs text-[#F5F3F7]">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-[#22C55E]" />
          <span>{feedback}</span>
        </div>
      )}

      {/* Upload Area + Recent Analyses */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <form
          onSubmit={handleUploadAnalyze}
          className="ts-glass-card rounded-2xl p-5 lg:col-span-7"
        >
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[#F5F3F7]">
              Submit Authorized APK for Static Inspection
            </h2>
            {!canEditCase && (
              <span className="inline-flex items-center gap-1 text-xs text-[#96919F]">
                <Lock className="h-3.5 w-3.5" /> Read-only access
              </span>
            )}
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              if (canEditCase) setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              if (canEditCase && e.dataTransfer.files?.[0]) {
                handleSelectFile(e.dataTransfer.files[0]);
              }
            }}
            className={`mt-4 flex flex-col items-center justify-center rounded-2xl border-2 border-dashed px-5 py-7 text-center transition ${
              dragActive
                ? "border-[#D946EF] bg-[#8B5CF6]/15"
                : "border-[#303039] bg-[#08070C]/65"
            }`}
          >
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-[#8B5CF6]/40 bg-[#241D2B] text-[#A855F7]">
              <Upload className="h-5 w-5" />
            </div>
            <p className="mt-3 text-xs font-medium text-[#F5F3F7]">
              {selectedFile
                ? `Ready: ${selectedFile.name} (${formatBytes(selectedFile.size)})`
                : "Drag and drop a .apk file here, or select from disk"}
            </p>
            <p className="mt-1 text-[11px] text-[#96919F]">
              Max size: 50 MB · Binary signature & ZIP traversal checks enforced
            </p>

            <label className="mt-4 inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[#303039] bg-[#241D2B] px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]">
              <span>Choose .apk File</span>
              <input
                type="file"
                accept=".apk,application/vnd.android.package-archive"
                disabled={!canEditCase || uploading}
                onChange={(e) => handleSelectFile(e.target.files?.[0] || null)}
                className="sr-only"
              />
            </label>
          </div>

          {clientValidationError && (
            <p className="mt-3 text-xs text-[#EC4899]">{clientValidationError}</p>
          )}

          <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
            <span className="text-[11px] text-[#96919F]">
              Validation status:{" "}
              <strong className="text-[#F5F3F7]">
                {uploading
                  ? "Analyzing statically..."
                  : selectedFile
                    ? "Extension & size pre-checked"
                    : "Awaiting .apk selection"}
              </strong>
            </span>

            <button
              type="submit"
              disabled={!canEditCase || !selectedFile || uploading}
              className="ts-btn-primary inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
            >
              {uploading ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Smartphone className="h-4 w-4" />
              )}
              <span>{uploading ? "Analyzing APK..." : "Run Static Analysis"}</span>
            </button>
          </div>
        </form>

        {/* Investigation APK History */}
        <div className="ts-glass-card rounded-2xl p-5 lg:col-span-5">
          <h2 className="text-sm font-semibold text-[#F5F3F7]">
            Case APK Analyses ({analysesList.length})
          </h2>
          <div className="mt-3 max-h-[245px] space-y-2 overflow-y-auto pr-1">
            {analysesList.length === 0 ? (
              <p className="rounded-xl border border-[#303039] bg-[#08070C]/55 p-4 text-xs text-[#96919F]">
                No APKs have been analyzed in this investigation yet.
              </p>
            ) : (
              analysesList.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelectAnalysis(item.id)}
                  className={`flex w-full items-start justify-between gap-3 rounded-xl border p-3 text-left transition ${
                    activeDetail?.id === item.id
                      ? "border-[#8B5CF6] bg-[#8B5CF6]/15"
                      : "border-[#303039] bg-[#241D2B]/45 hover:border-[#8B5CF6]/45"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-[#F5F3F7]">
                      {item.package_name || item.original_filename}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-[#96919F]">
                      {item.original_filename} · SHA-256: {item.sha256_hash.slice(0, 14)}...
                    </div>
                  </div>
                  <span className="shrink-0 rounded-full border border-[#22C55E]/40 bg-[#22C55E]/15 px-2 py-0.5 text-[10px] font-semibold text-[#22C55E]">
                    {item.validation_status}
                  </span>
                </button>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Analysis Details */}
      {loadingDetail ? (
        <LoadingState message="Loading static APK analysis findings..." />
      ) : !activeDetail ? (
        <EmptyState
          icon={Smartphone}
          title="No APK Analysis Loaded"
          description="Upload an authorized .apk archive above to inspect static manifest metadata, permission observations, and infrastructure indicators."
        />
      ) : (
        <div className="space-y-6">
          {/* 1. Static Metadata Section */}
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
                  Section A · Static Metadata
                </span>
                <h2 className="text-lg font-bold text-[#F5F3F7]">
                  {activeDetail.package_name || activeDetail.original_filename}
                </h2>
              </div>

              {activeDetail.evidence_record_id ? (
                <Link
                  to={`/evidence?investigationId=${selectedInvestigationId}`}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#22C55E]/40 bg-[#22C55E]/15 px-3.5 py-2 text-xs font-semibold text-[#22C55E]"
                >
                  <CheckCircle2 className="h-4 w-4" />
                  <span>Metadata Saved (Evidence #{activeDetail.evidence_record_id})</span>
                </Link>
              ) : (
                canEditCase && (
                  <button
                    type="button"
                    disabled={savingKey === "METADATA"}
                    onClick={() => handleSaveEvidence("METADATA")}
                    className="ts-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
                  >
                    <Database className="h-4 w-4" />
                    <span>
                      {savingKey === "METADATA"
                        ? "Saving Metadata..."
                        : "Save APK Metadata as Evidence"}
                    </span>
                  </button>
                )
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <StatCard
                title="Package & Version"
                value={activeDetail.version_name || "N/A"}
                caption={`Code: ${activeDetail.version_code || "N/A"} · ${
                  activeDetail.package_name || "Unknown package"
                }`}
                icon={Smartphone}
                accent="purple"
                isDemo={false}
              />
              <StatCard
                title="SDK Compatibility"
                value={`API ${activeDetail.target_sdk || "?"}`}
                caption={`Min SDK: ${activeDetail.min_sdk || "N/A"} · Static declaration`}
                icon={FileCode2}
                accent="magenta"
                isDemo={false}
              />
              <StatCard
                title="Permission Attention"
                value={activeDetail.permission_findings?.length ?? 0}
                caption={`${
                  (activeDetail.permission_findings || []).filter(
                    (f) => f.severity === "HIGH"
                  ).length
                } high-attention declarations`}
                icon={AlertTriangle}
                accent="pink"
                isDemo={false}
              />
              <StatCard
                title="Static Indicators"
                value={activeDetail.extracted_indicators?.length ?? 0}
                caption={`Size: ${formatBytes(activeDetail.file_size_bytes)} · ${
                  activeDetail.validation_status
                }`}
                icon={KeyRound}
                accent="green"
                isDemo={false}
              />
            </div>

            {/* SHA-256 Digest & Summary */}
            <div className="ts-glass-card rounded-2xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[#F5F3F7]">
                  Deterministic APK SHA-256 Hash
                </span>
                <button
                  type="button"
                  onClick={handleCopySha}
                  className="inline-flex items-center gap-1 text-xs font-medium text-[#A855F7] hover:text-[#D946EF]"
                >
                  {copiedSha ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-[#22C55E]" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" /> Copy SHA-256
                    </>
                  )}
                </button>
              </div>
              <div className="break-all rounded-xl border border-[#303039] bg-[#08070C]/80 px-3.5 py-2.5 font-mono text-xs text-[#C4B5FD]">
                {activeDetail.sha256_hash}
              </div>
              <p className="text-xs text-[#96919F]">{activeDetail.analysis_summary}</p>
            </div>

            {/* Manifest Components & Signing Certificates */}
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
              <div className="ts-glass-card rounded-2xl p-5">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#303039] pb-3">
                  <span className="text-sm font-semibold text-[#F5F3F7]">
                    Manifest Components
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {["activities", "services", "receivers", "providers"].map((tab) => (
                      <button
                        key={tab}
                        type="button"
                        onClick={() => setActiveComponentTab(tab)}
                        className={`rounded-lg px-2.5 py-1 text-[11px] font-medium capitalize transition ${
                          activeComponentTab === tab
                            ? "bg-[#8B5CF6] text-white"
                            : "bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7]"
                        }`}
                      >
                        {tab} ({componentLists[tab].length})
                      </button>
                    ))}
                  </div>
                </div>
                <div className="mt-3 max-h-[200px] space-y-1.5 overflow-y-auto font-mono text-xs">
                  {componentLists[activeComponentTab].length === 0 ? (
                    <p className="text-[#96919F]">No {activeComponentTab} declared.</p>
                  ) : (
                    componentLists[activeComponentTab].map((name) => (
                      <div
                        key={name}
                        className="break-all rounded-lg border border-[#303039] bg-[#08070C]/65 px-3 py-1.5 text-[#F5F3F7]"
                      >
                        {name}
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="ts-glass-card rounded-2xl p-5">
                <h3 className="border-b border-[#303039] pb-3 text-sm font-semibold text-[#F5F3F7]">
                  Signing Certificate Metadata ({activeDetail.signing_certificates?.length || 0})
                </h3>
                <div className="mt-3 max-h-[200px] space-y-2.5 overflow-y-auto text-xs">
                  {(activeDetail.signing_certificates || []).length === 0 ? (
                    <p className="text-[#96919F]">
                      No META-INF PKCS#7 signing certificates parsed statically.
                    </p>
                  ) : (
                    activeDetail.signing_certificates.map((cert) => (
                      <div
                        key={cert.sha256_fingerprint}
                        className="space-y-1 rounded-xl border border-[#303039] bg-[#08070C]/65 p-3"
                      >
                        <div className="font-semibold text-[#F5F3F7]">
                          {cert.entry_name} ({cert.signature_algorithm})
                        </div>
                        <div className="break-all text-[11px] text-[#C4B5FD]">
                          Subject: {cert.subject}
                        </div>
                        <div className="break-all text-[11px] text-[#96919F]">
                          Issuer: {cert.issuer}
                        </div>
                        <div className="break-all font-mono text-[10px] text-[#96919F]">
                          SHA-256: {cert.sha256_fingerprint}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* 2. Analyst Observations — Permission Findings */}
          <div className="ts-glass-card rounded-2xl p-5 space-y-4">
            <div>
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[#F5B942]">
                Section B · Analyst Observations (Non-Deterministic)
              </span>
              <h2 className="text-base font-bold text-[#F5F3F7]">
                Permission Analysis ({activeDetail.permission_findings?.length || 0})
              </h2>
            </div>
            <DataTable
              columns={permissionColumns}
              data={activeDetail.permission_findings || []}
              emptyState={
                <EmptyState
                  icon={Smartphone}
                  title="No Permissions Declared"
                  description="No Android permissions were declared in AndroidManifest.xml."
                />
              }
            />
          </div>

          {/* 3. Extracted Infrastructure Indicators */}
          <div className="ts-glass-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#D946EF]">
                  Section C · Extracted Technical Indicators (Unverified Static Findings)
                </span>
                <h2 className="text-base font-bold text-[#F5F3F7]">
                  Infrastructure & Hash Indicators ({filteredIndicators.length})
                </h2>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#96919F]" />
                  <input
                    type="text"
                    value={indicatorSearch}
                    onChange={(e) => setIndicatorSearch(e.target.value)}
                    placeholder="Filter indicator or source..."
                    className="rounded-xl border border-[#303039] bg-[#08070C]/80 py-1.5 pl-8 pr-3 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
                  />
                </div>

                <select
                  value={indicatorFilter}
                  onChange={(e) => setIndicatorFilter(e.target.value)}
                  className="rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 py-1.5 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
                >
                  <option value="ALL">All Types</option>
                  <option value="DOMAIN">DOMAIN</option>
                  <option value="URL">URL</option>
                  <option value="IP_ADDRESS">IP_ADDRESS</option>
                  <option value="FILE_HASH">FILE_HASH</option>
                </select>
              </div>
            </div>

            <DataTable
              columns={indicatorColumns}
              data={filteredIndicators}
              emptyState={
                <EmptyState
                  icon={Radar}
                  title="No Extracted Indicators"
                  description="No technical indicators match the active filter."
                />
              }
            />

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#303039] pt-3 text-xs text-[#96919F]">
              <span>
                Save verified static indicators to the Evidence Ledger before running Phase 7 Correlation and Graph pivoting.
              </span>
              <Link
                to={`/correlations?investigationId=${selectedInvestigationId}`}
                className="inline-flex items-center gap-1 font-semibold text-[#A855F7] hover:text-[#D946EF]"
              >
                <span>Open Correlation Workspace</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
