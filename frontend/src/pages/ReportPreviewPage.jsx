import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Download,
  Save,
  ShieldCheck,
  AlertCircle,
  CheckCircle2,
  Lock,
  Loader2,
  Sparkles,
  Clock,
  Award,
  Share2,
} from "lucide-react";

import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { LoadingState } from "../components/LoadingState";
import { useAuth } from "../context/AuthContext";
import { getInvestigation } from "../services/investigationService";
import {
  downloadInvestigationReportExport,
  getInvestigationReportDetail,
  updateInvestigationReport,
} from "../services/reportService";

export function ReportPreviewPage() {
  const { id, reportId } = useParams();
  const { user } = useAuth();

  const [investigation, setInvestigation] = useState(null);
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");

  const [analystNotes, setAnalystNotes] = useState("");
  const [reportStatus, setReportStatus] = useState("DRAFT");
  const [savingNotes, setSavingNotes] = useState(false);
  const [exportingFmt, setExportingFmt] = useState("");

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [invRes, repRes] = await Promise.all([
        getInvestigation(id),
        getInvestigationReportDetail(id, reportId),
      ]);
      setInvestigation(invRes);
      setReport(repRes);
      setAnalystNotes(repRes.analyst_notes || "");
      setReportStatus(repRes.status || "DRAFT");
    } catch (err) {
      setError(err?.message || "Failed to load report preview.");
    } finally {
      setLoading(false);
    }
  }, [id, reportId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const myMembership = investigation?.members?.find((m) => m.user_id === user?.id);
  const canEdit =
    Boolean(investigation) &&
    user?.role !== "VIEWER" &&
    (user?.role === "ADMIN" ||
      investigation?.created_by === user?.id ||
      myMembership?.permission === "OWNER" ||
      myMembership?.permission === "EDITOR");

  const handleSaveNotes = async (e) => {
    e.preventDefault();
    if (!canEdit) return;
    setSavingNotes(true);
    setError("");
    setFeedback("");
    try {
      const updated = await updateInvestigationReport(id, reportId, {
        analystNotes,
        status: reportStatus,
      });
      setReport(updated);
      setFeedback("Analyst notes and report status updated.");
    } catch (err) {
      setError(err?.message || "Unable to update analyst notes.");
    } finally {
      setSavingNotes(false);
    }
  };

  const handleExport = async (fmt) => {
    setExportingFmt(fmt);
    setError("");
    try {
      await downloadInvestigationReportExport(id, reportId, fmt);
    } catch (err) {
      setError(err?.message || `Export failed for ${fmt.toUpperCase()}.`);
    } finally {
      setExportingFmt("");
    }
  };

  if (loading) {
    return <LoadingState message="Compiling report preview..." />;
  }

  if (!report) {
    return (
      <div className="space-y-4">
        <Link
          to="/reports"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#A855F7]"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Reports
        </Link>
        <div className="ts-glass-card rounded-2xl p-6 text-sm text-[#EC4899]">
          {error || "Report not found."}
        </div>
      </div>
    );
  }

  const sections = report.report_data || {};
  const cover = sections.cover || {};
  const exec = sections.executive_summary || {};
  const scope = sections.investigation_scope || {};
  const evidenceItems = sections.evidence_summary || [];
  const corrItems = sections.correlation_findings || [];
  const apkItems = sections.apk_analysis_summary || [];
  const osintItems = sections.osint_findings || [];
  const integ = sections.integrity_and_limitations || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link
          to={`/reports?investigationId=${id}`}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#A855F7] hover:text-[#D946EF]"
        >
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Reports
        </Link>

        <Link
          to={`/copilot?investigationId=${id}`}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#C4B5FD] hover:text-[#D946EF]"
        >
          <Sparkles className="h-3.5 w-3.5" /> Ask AI Copilot About This Case
        </Link>
      </div>

      <PageHeader
        title={report.title}
        subtitle={`Report #${report.id} · ${cover.case_reference || `Case #${id}`} · Generated ${
          cover.report_generated_at_utc || report.generated_at_utc
        }`}
        badge={report.status}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {["pdf", "json", "csv"].map((fmt) => (
              <button
                key={fmt}
                type="button"
                disabled={exportingFmt === fmt}
                onClick={() => handleExport(fmt)}
                className={
                  fmt === "pdf"
                    ? "ts-btn-primary inline-flex min-h-[38px] items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
                    : "inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6] disabled:opacity-60"
                }
              >
                <Download className="h-3.5 w-3.5" />
                <span>
                  {exportingFmt === fmt
                    ? `Exporting ${fmt.toUpperCase()}...`
                    : `Export ${fmt.toUpperCase()}`}
                </span>
              </button>
            ))}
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

      {/* Section 1 & 2: Cover & Executive Summary */}
      <div className="ts-glass-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#303039] pb-3">
          <div>
            <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
              Sections 1 & 2 · Cover & Executive Summary
            </span>
            <h2 className="text-base font-bold text-[#F5F3F7]">
              {cover.brand || "TraceSutra – Investigator OSINT Assistant"}
            </h2>
          </div>
          <span className="rounded-lg border border-[#303039] bg-[#241D2B] px-2.5 py-1 text-xs text-[#96919F]">
            Creator: {cover.report_creator?.email || "Investigator"}
          </span>
        </div>

        <p className="text-xs leading-relaxed text-[#F5F3F7]">
          <strong>Investigation Purpose:</strong> {exec.investigation_purpose}
        </p>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <StatCard
            title="Evidence Records"
            value={exec.evidence_records_count ?? 0}
            icon={ShieldCheck}
            accent="purple"
            isDemo={false}
          />
          <StatCard
            title="Indicators"
            value={exec.indicators_count ?? 0}
            accent="magenta"
            isDemo={false}
          />
          <StatCard
            title="Correlations & Warnings"
            value={`${exec.correlation_relationships_count ?? 0} / ${exec.warnings_count ?? 0}`}
            accent="pink"
            isDemo={false}
          />
          <StatCard
            title="Ledger Integrity"
            value={exec.latest_ledger_integrity_status || "UNKNOWN"}
            accent="green"
            isDemo={false}
          />
        </div>
      </div>

      {/* Section 3: Investigation Scope */}
      <div className="ts-glass-card rounded-2xl p-5 space-y-2.5 text-xs">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
          Section 3 · Investigation Scope & Limitations
        </span>
        <p className="text-[#F5F3F7]">
          <strong>Description:</strong> {scope.case_description}
        </p>
        <p className="text-[#96919F]">
          <strong>Analysis Period (UTC):</strong> {scope.analysis_period_start_utc} →{" "}
          {scope.analysis_period_end_utc}
        </p>
        <p className="text-[#96919F]">
          <strong>Included Data Sources:</strong>{" "}
          {(scope.included_data_sources || []).join(", ") || "None"}
        </p>
        <p className="rounded-xl border border-[#303039] bg-[#241D2B]/55 p-3 text-[#96919F]">
          {scope.explicit_limitations}
        </p>
      </div>

      {/* Section 4: Evidence Summary */}
      <div className="ts-glass-card rounded-2xl p-5 space-y-3">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
          Section 4 · Evidence Ledger Summary ({evidenceItems.length})
        </span>
        {evidenceItems.length === 0 ? (
          <p className="text-xs text-[#96919F]">No Evidence Ledger records persisted.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-xs">
              <thead>
                <tr className="border-b border-[#303039] text-[#96919F]">
                  <th className="py-2 pr-3">ID</th>
                  <th className="py-2 pr-3">Source / Type</th>
                  <th className="py-2 pr-3">Indicator</th>
                  <th className="py-2 pr-3">Timestamp (UTC)</th>
                  <th className="py-2 pr-3">Content & Chain Hashes</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#303039]/70">
                {evidenceItems.map((ev) => (
                  <tr key={ev.evidence_id}>
                    <td className="py-2 pr-3 font-mono text-[#C4B5FD]">#{ev.evidence_id}</td>
                    <td className="py-2 pr-3">
                      {ev.source_name} / {ev.evidence_type}
                    </td>
                    <td className="py-2 pr-3 font-mono">{ev.original_indicator}</td>
                    <td className="py-2 pr-3 text-[#96919F]">{ev.collected_at_utc}</td>
                    <td className="py-2 pr-3 font-mono text-[10px] text-[#96919F]">
                      <div>C: {ev.content_hash}</div>
                      <div>H: {ev.chain_hash}</div>
                    </td>
                    <td className="py-2 font-semibold text-[#22C55E]">
                      {ev.verification_status}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Sections 5, 6, 7: Correlations, APK, OSINT */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <div className="ts-glass-card rounded-2xl p-5 space-y-2.5 text-xs">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#D946EF]">
            Section 5 · Correlation Findings ({corrItems.length})
          </span>
          {corrItems.length === 0 ? (
            <p className="text-[#96919F]">No correlation relationships persisted.</p>
          ) : (
            corrItems.map((c) => (
              <div
                key={c.correlation_id}
                className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3 space-y-1"
              >
                <div className="font-semibold text-[#F5F3F7]">
                  Correlation #{c.correlation_id} [{c.confidence}]
                </div>
                <div className="text-[#C4B5FD]">{c.rule_name}</div>
                <div className="font-mono text-[11px] text-[#96919F]">
                  {c.source_indicator} ↔ {c.target_indicator}
                </div>
                <div className="text-[11px] text-[#96919F]">
                  Review: {c.review_status} · Warnings: {(c.warnings || []).length}
                </div>
              </div>
            ))
          )}
        </div>

        <div className="ts-glass-card rounded-2xl p-5 space-y-2.5 text-xs">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#EC4899]">
            Section 6 · APK Static Analysis ({apkItems.length})
          </span>
          {apkItems.length === 0 ? (
            <p className="text-[#96919F]">No static APK analyses recorded.</p>
          ) : (
            apkItems.map((apk) => (
              <div
                key={apk.analysis_id}
                className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3 space-y-1"
              >
                <div className="font-semibold text-[#F5F3F7]">
                  {apk.package_name || apk.original_filename}
                </div>
                <div className="break-all font-mono text-[10px] text-[#96919F]">
                  SHA-256: {apk.sha256_hash}
                </div>
                <div className="text-[11px] text-[#96919F]">
                  {(apk.permission_findings || []).length} permission finding(s) ·{" "}
                  {(apk.extracted_indicators || []).length} static indicator(s)
                </div>
              </div>
            ))
          )}
        </div>

        <div className="ts-glass-card rounded-2xl p-5 space-y-2.5 text-xs">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
            Section 7 · OSINT Findings ({osintItems.length})
          </span>
          {osintItems.length === 0 ? (
            <p className="text-[#96919F]">No OSINT lookup records saved.</p>
          ) : (
            osintItems.slice(0, 12).map((o) => (
              <div
                key={o.result_id}
                className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3 space-y-1"
              >
                <div className="flex justify-between font-semibold text-[#F5F3F7]">
                  <span>{o.source_name}</span>
                  <span>{o.lookup_status}</span>
                </div>
                <div className="break-all font-mono text-[11px] text-[#C4B5FD]">
                  {o.indicator}
                </div>
                <div className="text-[10px] text-[#96919F]">{o.lookup_timestamp_utc}</div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Section 8: Editable Analyst Notes & Conclusion */}
      <form
        onSubmit={handleSaveNotes}
        className="ts-glass-card rounded-2xl p-5 space-y-3 border border-[#8B5CF6]/40"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="text-[11px] font-semibold uppercase tracking-wider text-[#F5B942]">
              Section 8 · Analyst Notes & Conclusion (Analyst-Authored · Separate from System Findings)
            </span>
            <h3 className="text-sm font-bold text-[#F5F3F7]">
              Investigator Commentary
            </h3>
          </div>
          {!canEdit && (
            <span className="inline-flex items-center gap-1 text-xs text-[#96919F]">
              <Lock className="h-3.5 w-3.5" /> Read-only (VIEWER)
            </span>
          )}
        </div>

        <textarea
          rows={4}
          value={analystNotes}
          disabled={!canEdit || savingNotes}
          onChange={(e) => setAnalystNotes(e.target.value)}
          placeholder="Document evidence-based analyst commentary without asserting unverified attribution..."
          className="w-full rounded-xl border border-[#303039] bg-[#08070C]/80 p-3 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6] disabled:opacity-65"
        />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <select
            value={reportStatus}
            disabled={!canEdit || savingNotes}
            onChange={(e) => setReportStatus(e.target.value)}
            className="rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 py-2 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6] disabled:opacity-65"
          >
            <option value="DRAFT">DRAFT</option>
            <option value="FINALIZED">FINALIZED</option>
            <option value="ARCHIVED">ARCHIVED</option>
          </select>

          {canEdit && (
            <button
              type="submit"
              disabled={savingNotes}
              className="ts-btn-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
            >
              {savingNotes ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Save className="h-4 w-4" />
              )}
              <span>{savingNotes ? "Saving..." : "Save Analyst Notes"}</span>
            </button>
          )}
        </div>
      </form>

      {/* Section 9: Integrity & Limitations */}
      <div className="ts-glass-card rounded-2xl p-5 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#22C55E]">
            Section 9 · Evidence Integrity, Final Chain Hash &amp; Limitations
          </span>
          <span className="rounded-full border border-[#303039] bg-[#241D2B] px-2.5 py-0.5 font-mono text-[10px] text-[#C4B5FD]">
            Case ID #{integ.investigation_id || id}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3">
            <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
              Evidence Records
            </div>
            <div className="mt-1 font-mono text-sm font-bold text-[#F5F3F7]">
              {integ.total_evidence_count ?? evidenceItems.length}
            </div>
          </div>
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3">
            <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
              OSINT Lookups (OK / Failed)
            </div>
            <div className="mt-1 font-mono text-sm font-bold text-[#F5F3F7]">
              {integ.successful_lookup_count ?? 0} / {integ.failed_lookup_count ?? 0}
            </div>
          </div>
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3">
            <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
              Chain Verification Status
            </div>
            <div className="mt-1 font-mono text-sm font-bold text-[#22C55E]">
              {integ.chain_verification_status || integ.current_chain_status || "UNKNOWN"}
            </div>
          </div>
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3">
            <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
              Checkpoint Comparison
            </div>
            <div className="mt-1 font-mono text-sm font-bold text-[#C4B5FD]">
              {integ.checkpoint_verification_status || "NOT_CREATED"}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3 space-y-1">
            <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
              Final Evidence Chain Hash (SHA-256)
            </div>
            <div className="break-all font-mono text-[11px] text-[#C4B5FD]">
              {integ.final_chain_hash || "N/A"}
            </div>
          </div>
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3 space-y-1">
            <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
              Latest Checkpoint Hash &amp; Timestamp (UTC)
            </div>
            <div className="break-all font-mono text-[11px] text-[#F5F3F7]">
              {integ.latest_checkpoint_hash || "No checkpoint recorded yet"}
            </div>
            {integ.latest_checkpoint_timestamp_utc && (
              <div className="font-mono text-[10px] text-[#96919F]">
                Checkpoint UTC: {integ.latest_checkpoint_timestamp_utc}
              </div>
            )}
          </div>
        </div>

        <p className="text-[#F5F3F7]">
          <strong>Chain Summary:</strong> {integ.chain_summary}{" "}
          <span className="font-mono text-[11px] text-[#96919F]">
            (Report UTC: {integ.report_generated_at_utc || cover.report_generated_at_utc})
          </span>
        </p>

        {integ.latest_recorded_verification && (
          <p className="text-[#96919F]">
            <strong>Latest Manual Chain Verification:</strong>{" "}
            {integ.latest_recorded_verification.verification_status} at{" "}
            {integ.latest_recorded_verification.verified_at_utc}
          </p>
        )}
        {(integ.missing_data_notes || []).length > 0 && (
          <ul className="list-disc space-y-1 pl-5 text-[#96919F]">
            {integ.missing_data_notes.map((note, idx) => (
              <li key={idx}>{note}</li>
            ))}
          </ul>
        )}
        {integ.verification_distinction && (
          <p className="rounded-xl border border-[#8B5CF6]/30 bg-[#241D2B]/45 p-3 text-[#C4B5FD]">
            {integ.verification_distinction}
          </p>
        )}
        <p className="rounded-xl border border-[#303039] bg-[#241D2B]/55 p-3 text-[#96919F]">
          {integ.integrity_limitations}
        </p>
      </div>

      {/* Report Extensions Integration: Timeline, IQS & Graph Evidence */}
      <div className="ts-glass-card rounded-2xl p-5 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
            Extended Report Modules · Timeline, IQS &amp; Graph Evidence
          </span>
          <span className="rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 px-2.5 py-0.5 text-[10px] font-semibold text-[#C4B5FD]">
            Navigation &amp; Traceability Integrated
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[#F5F3F7]">
                <Clock className="h-3.5 w-3.5 text-[#A855F7]" />
                Investigation Timeline
              </span>
              <span className="rounded-full border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2 py-0.5 text-[10px] font-semibold text-[#F5B942]">
                Planned Engine
              </span>
            </div>
            <p className="text-[11px] text-[#96919F]">
              Chronological reconstruction is scheduled for inclusion in compiled report exports; no synthetic events are shown.
            </p>
            <Link
              to={`/timeline?investigationId=${id}`}
              className="inline-block text-[11px] font-medium text-[#A855F7] hover:text-[#D946EF]"
            >
              Open Investigation Timeline →
            </Link>
          </div>

          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[#F5F3F7]">
                <Award className="h-3.5 w-3.5 text-[#F5B942]" />
                Investigation Quality (IQS)
              </span>
              <span className="rounded-full border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2 py-0.5 text-[10px] font-semibold text-[#F5B942]">
                Planned Engine
              </span>
            </div>
            <p className="text-[11px] text-[#96919F]">
              Automated IQS scorecards are pending engine implementation and are not fabricated in this snapshot.
            </p>
            <Link
              to={`/quality?investigationId=${id}`}
              className="inline-block text-[11px] font-medium text-[#A855F7] hover:text-[#D946EF]"
            >
              Open Investigation Quality →
            </Link>
          </div>

          <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[#F5F3F7]">
                <Share2 className="h-3.5 w-3.5 text-[#EC4899]" />
                Graph Evidence Links
              </span>
              <span className="rounded-full border border-[#22C55E]/40 bg-[#22C55E]/10 px-2 py-0.5 text-[10px] font-semibold text-[#22C55E]">
                {corrItems.length} Persisted
              </span>
            </div>
            <p className="text-[11px] text-[#96919F]">
              This report references {corrItems.length} persisted correlation relationship(s) and {evidenceItems.length} evidence record(s).
            </p>
            <Link
              to={`/graph?investigationId=${id}`}
              className="inline-block text-[11px] font-medium text-[#A855F7] hover:text-[#D946EF]"
            >
              Inspect Interactive Graph →
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
