import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  FileText,
  Download,
  Plus,
  Search,
  Eye,
  Loader2,
  AlertCircle,
  CheckCircle2,
  Lock,
  Sparkles,
  Clock,
  Award,
  Share2,
} from "lucide-react";

import { PageHeader } from "../components/PageHeader";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";
import {
  downloadInvestigationReportExport,
  generateInvestigationReport,
  listAllAccessibleReports,
  listInvestigationReports,
} from "../services/reportService";

const STATUS_BADGES = {
  DRAFT: "border-[#F59E0B]/45 bg-[#F59E0B]/15 text-[#F5B942]",
  FINALIZED: "border-[#22C55E]/45 bg-[#22C55E]/15 text-[#22C55E]",
  ARCHIVED: "border-[#303039] bg-[#241D2B] text-[#96919F]",
};

export function ReportsPage() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "ALL";

  const [investigations, setInvestigations] = useState([]);
  const [selectedCaseFilter, setSelectedCaseFilter] = useState(initialCaseId);
  const [reports, setReports] = useState([]);
  const [search, setSearch] = useState("");

  const [bootLoading, setBootLoading] = useState(true);
  const [loadingReports, setLoadingReports] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [exportingKey, setExportingKey] = useState("");
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");

  const [showCreateForm, setShowCreateForm] = useState(false);
  const [targetCaseId, setTargetCaseId] = useState(
    initialCaseId !== "ALL" ? initialCaseId : ""
  );
  const [reportTitle, setReportTitle] = useState("");
  const [reportStatus, setReportStatus] = useState("DRAFT");
  const [analystNotes, setAnalystNotes] = useState("");

  const targetInvestigation = investigations.find(
    (inv) => String(inv.id) === String(targetCaseId)
  );
  const myTargetMembership = targetInvestigation?.members?.find(
    (m) => m.user_id === user?.id
  );
  const canGenerateForTarget =
    Boolean(targetInvestigation) &&
    user?.role !== "VIEWER" &&
    (user?.role === "ADMIN" ||
      targetInvestigation?.created_by === user?.id ||
      myTargetMembership?.permission === "OWNER" ||
      myTargetMembership?.permission === "EDITOR");

  useEffect(() => {
    let cancelled = false;
    const loadCases = async () => {
      setBootLoading(true);
      try {
        const res = await listInvestigations({ includeArchived: true });
        if (!cancelled) {
          const items = res.items || [];
          setInvestigations(items);
          if (initialCaseId === "ALL" && items.length > 0) {
            setTargetCaseId(String(items[0].id));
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

  const loadReports = useCallback(async () => {
    setLoadingReports(true);
    setError("");
    try {
      const res =
        selectedCaseFilter && selectedCaseFilter !== "ALL"
          ? await listInvestigationReports(selectedCaseFilter, { page: 1, pageSize: 50 })
          : await listAllAccessibleReports({ page: 1, pageSize: 50 });
      setReports(res.items || []);
    } catch (err) {
      setError(err?.message || "Failed to load investigation reports.");
    } finally {
      setLoadingReports(false);
    }
  }, [selectedCaseFilter]);

  useEffect(() => {
    if (!bootLoading) {
      loadReports();
    }
  }, [bootLoading, loadReports]);

  const handleCaseFilterChange = (val) => {
    setSelectedCaseFilter(val);
    if (val !== "ALL") {
      setTargetCaseId(val);
      setSearchParams({ investigationId: val });
    } else {
      setSearchParams({});
    }
  };

  const handleGenerate = async (e) => {
    e.preventDefault();
    if (!targetCaseId || !canGenerateForTarget) return;
    setGenerating(true);
    setError("");
    setFeedback("");
    try {
      const created = await generateInvestigationReport(targetCaseId, {
        title: reportTitle.trim() || null,
        status: reportStatus,
        analystNotes: analystNotes.trim(),
      });
      setShowCreateForm(false);
      setReportTitle("");
      setAnalystNotes("");
      setFeedback(`Report #${created.id} compiled from persisted investigation records.`);
      await loadReports();
      navigate(`/investigations/${created.investigation_id}/reports/${created.id}`);
    } catch (err) {
      setError(err?.message || "Report generation failed.");
    } finally {
      setGenerating(false);
    }
  };

  const handleExport = async (row, format) => {
    const key = `${row.id}-${format}`;
    setExportingKey(key);
    setError("");
    try {
      await downloadInvestigationReportExport(row.investigation_id, row.id, format);
    } catch (err) {
      setError(err?.message || `Failed to export ${format.toUpperCase()} report.`);
    } finally {
      setExportingKey("");
    }
  };

  const filteredReports = reports.filter((row) => {
    if (!search.trim()) return true;
    const q = search.trim().toLowerCase();
    return (
      String(row.id).includes(q) ||
      (row.title || "").toLowerCase().includes(q) ||
      (row.case_reference || "").toLowerCase().includes(q) ||
      (row.status || "").toLowerCase().includes(q)
    );
  });

  const columns = [
    {
      key: "id",
      label: "Report ID",
      render: (row) => (
        <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
          RPT-{row.id}
        </span>
      ),
    },
    {
      key: "case_reference",
      label: "Case Reference & Title",
      cellClassName: "whitespace-normal min-w-[230px]",
      render: (row) => (
        <div>
          <div className="text-xs font-semibold text-[#F5F3F7]">{row.title}</div>
          <div className="text-[11px] text-[#96919F]">
            {row.case_reference || `Case #${row.investigation_id}`} · {row.evidence_count} evidence ·{" "}
            {row.correlations_count} correlations
          </div>
        </div>
      ),
    },
    {
      key: "status",
      label: "Status",
      render: (row) => (
        <span
          className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
            STATUS_BADGES[row.status] || STATUS_BADGES.DRAFT
          }`}
        >
          {row.status}
        </span>
      ),
    },
    {
      key: "integrity_status",
      label: "Integrity",
      render: (row) => (
        <span className="rounded-lg border border-[#303039] bg-[#241D2B]/70 px-2 py-0.5 font-mono text-[11px] text-[#22C55E]">
          {row.integrity_status}
        </span>
      ),
    },
    {
      key: "generated_at_utc",
      label: "Generated (UTC)",
      render: (row) => (
        <span className="text-xs text-[#96919F]">
          {new Date(row.generated_at_utc).toISOString().replace("T", " ").slice(0, 19)} UTC
        </span>
      ),
    },
    {
      key: "actions",
      label: "Preview & Export",
      render: (row) => (
        <div className="flex flex-wrap items-center gap-1.5">
          <Link
            to={`/investigations/${row.investigation_id}/reports/${row.id}`}
            className="inline-flex items-center gap-1 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2.5 py-1 text-[11px] font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25"
          >
            <Eye className="h-3.5 w-3.5 text-[#A855F7]" />
            <span>Preview</span>
          </Link>
          {["pdf", "json", "csv"].map((fmt) => (
            <button
              key={fmt}
              type="button"
              disabled={exportingKey === `${row.id}-${fmt}`}
              onClick={() => handleExport(row, fmt)}
              className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#241D2B] px-2 py-1 text-[11px] font-semibold uppercase text-[#F5F3F7] hover:border-[#D946EF] disabled:opacity-50"
            >
              <Download className="h-3 w-3" />
              <span>{exportingKey === `${row.id}-${fmt}` ? "..." : fmt}</span>
            </button>
          ))}
        </div>
      ),
    },
  ];

  if (bootLoading) {
    return <LoadingState message="Loading investigation reports workspace..." />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Reports"
        subtitle="Compile 9-section evidence-backed investigation reports with SHA-256 verification metadata and PDF/JSON/CSV export."
        badge="Evidence-Backed"
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            <select
              aria-label="Filter reports by investigation"
              value={selectedCaseFilter}
              onChange={(e) => handleCaseFilterChange(e.target.value)}
              className="min-h-[40px] min-w-[200px] rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
            >
              <option value="ALL">All Authorized Cases</option>
              {investigations.map((inv) => (
                <option key={inv.id} value={String(inv.id)}>
                  {inv.case_reference} — {inv.case_title}
                </option>
              ))}
            </select>

            {targetCaseId && (
              <>
                <Link
                  to={`/timeline?investigationId=${targetCaseId}`}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]"
                >
                  <Clock className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>Timeline</span>
                </Link>
                <Link
                  to={`/quality?investigationId=${targetCaseId}`}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]"
                >
                  <Award className="h-3.5 w-3.5 text-[#F5B942]" />
                  <span>Quality (IQS)</span>
                </Link>
                <Link
                  to={`/graph?investigationId=${targetCaseId}`}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]"
                >
                  <Share2 className="h-3.5 w-3.5 text-[#EC4899]" />
                  <span>Graph</span>
                </Link>
                <Link
                  to={`/copilot?investigationId=${targetCaseId}`}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]"
                >
                  <Sparkles className="h-3.5 w-3.5 text-[#D946EF]" />
                  <span>AI Copilot</span>
                </Link>
              </>
            )}

            {user?.role !== "VIEWER" && (
              <button
                type="button"
                onClick={() => setShowCreateForm((v) => !v)}
                className="ts-btn-primary inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-white"
              >
                <Plus className="h-4 w-4" />
                <span>Generate Report</span>
              </button>
            )}
          </div>
        }
      />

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

      {showCreateForm && (
        <form
          onSubmit={handleGenerate}
          className="ts-glass-card rounded-2xl p-5 space-y-4 border border-[#8B5CF6]/45"
        >
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[#F5F3F7]">
              Compile New Investigation Report (9 Structured Sections)
            </h2>
            {!canGenerateForTarget && (
              <span className="inline-flex items-center gap-1 text-xs text-[#96919F]">
                <Lock className="h-3.5 w-3.5" /> Select a case you can edit
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-[#96919F]">
                Investigation
              </label>
              <select
                value={targetCaseId}
                onChange={(e) => setTargetCaseId(e.target.value)}
                required
                className="w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 py-2 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
              >
                <option value="">Select investigation...</option>
                {investigations.map((inv) => (
                  <option key={inv.id} value={String(inv.id)}>
                    {inv.case_reference} — {inv.case_title}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-[#96919F]">
                Report Title (Optional)
              </label>
              <input
                type="text"
                value={reportTitle}
                onChange={(e) => setReportTitle(e.target.value)}
                placeholder="Defaults to Case Reference Report"
                className="w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 py-2 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-[#96919F]">
                Initial Report Status
              </label>
              <select
                value={reportStatus}
                onChange={(e) => setReportStatus(e.target.value)}
                className="w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 py-2 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
              >
                <option value="DRAFT">DRAFT</option>
                <option value="FINALIZED">FINALIZED</option>
              </select>
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-[#96919F]">
              Analyst Notes & Conclusion (Stored Separately from System Findings)
            </label>
            <textarea
              rows={3}
              value={analystNotes}
              onChange={(e) => setAnalystNotes(e.target.value)}
              placeholder="Document analyst observations, caveats, and next verification steps..."
              className="w-full rounded-xl border border-[#303039] bg-[#08070C]/80 p-3 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
            />
          </div>

          <div className="flex flex-wrap justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowCreateForm(false)}
              className="rounded-xl border border-[#303039] bg-[#241D2B] px-4 py-2 text-xs font-medium text-[#96919F] hover:text-[#F5F3F7]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!canGenerateForTarget || generating}
              className="ts-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
            >
              {generating ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <FileText className="h-4 w-4" />
              )}
              <span>{generating ? "Generating Report..." : "Compile & Preview Report"}</span>
            </button>
          </div>
        </form>
      )}

      {/* Search Bar */}
      <div className="ts-glass-card flex flex-col gap-3 rounded-2xl p-4 sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Search reports"
            placeholder="Search persisted reports by title, case reference, or status..."
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/70 pl-9 pr-4 text-xs text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none"
          />
        </div>
      </div>

      {loadingReports ? (
        <LoadingState message="Loading generated investigation reports..." />
      ) : (
        <DataTable
          title="Generated Reports"
          subtitle="Persisted case reports with SHA-256 verification snapshots and multi-format export"
          columns={columns}
          data={filteredReports}
          emptyState={
            <EmptyState
              icon={FileText}
              title="No investigation reports generated"
              description="Compile a report above to snapshot saved evidence, correlations, OSINT lookups, APK metadata, and integrity status."
            />
          }
        />
      )}
    </div>
  );
}
