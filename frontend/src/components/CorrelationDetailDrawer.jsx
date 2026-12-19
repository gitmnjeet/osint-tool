import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  X,
  AlertTriangle,
  ExternalLink,
  Clock,
  Database,
  Loader2,
  CheckCircle2,
  XCircle,
  Info,
  History,
  ShieldAlert,
} from "lucide-react";
import { ConfidenceBadge } from "./ConfidenceBadge";
import { IntegrityBadge } from "./IntegrityBadge";
import { ReviewGovernanceModal } from "./ReviewGovernanceModal";

export function CorrelationDetailDrawer({
  detail,
  loading,
  canReview,
  onClose,
  onSaveReview,
}) {
  const [modalAction, setModalAction] = useState(null);
  const [feedback, setFeedback] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!detail) return;
    setModalAction(null);
    setFeedback("");
    setError("");
  }, [detail]);

  if (!detail && !loading) return null;

  const supportingIds = detail
    ? Array.from(
        new Set([
          ...(detail.source_evidence_ids || []),
          ...(detail.target_evidence_ids || []),
        ])
      ).sort((a, b) => a - b)
    : [];

  const handleGovernanceSubmit = async ({ reviewStatus, reviewNotes }) => {
    if (!detail) return;
    setError("");
    setFeedback("");
    await onSaveReview(detail.id, { reviewStatus, reviewNotes });
    setFeedback(
      reviewStatus === "CONFIRMED"
        ? "Relationship confirmed and recorded in immutable review history."
        : reviewStatus === "DISMISSED_FALSE_LINK"
          ? "Relationship rejected as false link and preserved in audit history."
          : "Analyst review decision recorded in audit history."
    );
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="correlation-drawer-title"
    >
      <div
        className="fixed inset-0 bg-[#08070C]/80 backdrop-blur-sm"
        onClick={onClose}
      />

      <aside className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-[#303039] bg-[#17151B] shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              {detail && (
                <>
                  <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
                    {detail.rule_id}
                  </span>
                  <ConfidenceBadge
                    confidence={
                      detail.effective_confidence_label || detail.confidence_label
                    }
                  />
                  <ConfidenceBadge confidence={detail.confidence} />
                </>
              )}
            </div>
            <h2
              id="correlation-drawer-title"
              className="mt-1.5 text-base font-bold text-[#F5F3F7] truncate"
            >
              {detail
                ? `${detail.source_indicator} ↔ ${detail.target_indicator}`
                : "Loading Correlation Details..."}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close correlation drawer"
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-12 text-xs text-[#96919F]">
              <Loader2 className="h-4 w-4 animate-spin text-[#8B5CF6]" />
              <span>Loading supporting evidence and confidence explanation...</span>
            </div>
          ) : (
            <>
              {/* Explainable Confidence Summary */}
              <div className="rounded-xl border border-[#8B5CF6]/35 bg-[#241D2B]/45 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
                    Explainable Confidence Evaluation
                  </span>
                  {detail.evaluated_at_utc && (
                    <span className="font-mono text-[10px] text-[#96919F]">
                      Evaluated: {new Date(detail.evaluated_at_utc).toISOString()}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-4">
                  <div className="rounded-lg border border-[#303039] bg-[#08070C]/65 p-2.5">
                    <div className="text-[10px] text-[#96919F]">Calculated</div>
                    <div className="mt-1 font-semibold text-[#F5F3F7]">
                      {detail.confidence_label}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[#303039] bg-[#08070C]/65 p-2.5">
                    <div className="text-[10px] text-[#96919F]">Effective</div>
                    <div className="mt-1 font-semibold text-[#C4B5FD]">
                      {detail.effective_confidence_label}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[#303039] bg-[#08070C]/65 p-2.5">
                    <div className="text-[10px] text-[#96919F]">Corroboration</div>
                    <div className="mt-1 font-semibold text-[#F5F3F7]">
                      {detail.corroboration_count} provider(s)
                    </div>
                  </div>
                  <div className="rounded-lg border border-[#303039] bg-[#08070C]/65 p-2.5">
                    <div className="text-[10px] text-[#96919F]">Freshness</div>
                    <div className="mt-1 font-semibold text-[#F5F3F7]">
                      {detail.freshness_status}
                    </div>
                  </div>
                </div>

                {detail.confidence_explanation?.length > 0 && (
                  <ul className="list-disc space-y-1 pl-4 text-xs text-[#F5F3F7]">
                    {detail.confidence_explanation.map((line, idx) => (
                      <li key={idx} className="leading-relaxed">
                        {line}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Rule Explanation & Limitations */}
              <div className="space-y-3">
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-4 space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
                    Rule Explanation ({detail.rule_name})
                  </div>
                  <p className="text-sm leading-relaxed text-[#F5F3F7]">
                    {detail.explanation}
                  </p>
                </div>

                <div className="flex items-start gap-2.5 rounded-xl border border-[#8B5CF6]/30 bg-[#08070C]/70 p-3.5 text-xs text-[#96919F]">
                  <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
                  <div>
                    <span className="font-semibold text-[#F5F3F7]">Limitations: </span>
                    {detail.limitations}
                  </div>
                </div>
              </div>

              {/* Source Reliability & Freshness Details */}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/35 p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                      Source Reliability
                    </span>
                    <span className="rounded border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 px-2 py-0.5 text-[10px] font-semibold text-[#C4B5FD]">
                      {detail.source_reliability_category}
                    </span>
                  </div>
                  <div className="space-y-1.5 text-[11px]">
                    {(detail.source_reliability_details || []).map((sd) => (
                      <div
                        key={sd.evidence_id}
                        className="rounded-lg bg-[#08070C]/80 px-2.5 py-2 flex items-center justify-between gap-2"
                      >
                        <span className="font-mono text-[#F5F3F7]">
                          EV-{sd.evidence_id} · {sd.display_name}
                        </span>
                        <span className="text-[#96919F]">
                          {sd.is_primary_source ? "Primary" : "Third-Party"}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/35 p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                      Freshness Policy Status
                    </span>
                    <span className="rounded border border-[#303039] bg-[#08070C] px-2 py-0.5 text-[10px] font-semibold text-[#F5F3F7]">
                      {detail.freshness_status}
                    </span>
                  </div>
                  <div className="space-y-1.5 text-[11px]">
                    {(detail.freshness_details || []).map((fd) => (
                      <div
                        key={fd.evidence_id}
                        className="rounded-lg bg-[#08070C]/80 px-2.5 py-2 flex items-center justify-between gap-2"
                      >
                        <span className="font-mono text-[#F5F3F7]">
                          EV-{fd.evidence_id} ({fd.evidence_type})
                        </span>
                        <span
                          className={
                            fd.is_stale ? "text-[#F5B942] font-semibold" : "text-[#22C55E]"
                          }
                        >
                          {fd.freshness_status} ({fd.age_days ?? "?"}d)
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Detected Conflicts */}
              {detail.conflicts?.length > 0 && (
                <div className="space-y-2.5">
                  <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#EC4899]">
                    <ShieldAlert className="h-4 w-4" />
                    <span>Detected Conflicts ({detail.conflicts.length})</span>
                  </h3>
                  <div className="space-y-2">
                    {detail.conflicts.map((c, idx) => (
                      <div
                        key={`${c.conflict_type}-${idx}`}
                        className="rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 p-3.5 text-xs space-y-1"
                      >
                        <div className="flex items-center justify-between font-semibold text-[#EC4899]">
                          <span className="font-mono">{c.conflict_type}</span>
                          <span>{c.severity}</span>
                        </div>
                        <p className="text-[#F5F3F7]">{c.reason}</p>
                        <p className="text-[#96919F]">{c.recommended_review}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Matching Attributes & Score Components */}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/35 p-4 space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    Matching Attributes
                  </div>
                  <pre className="max-h-40 overflow-auto rounded-lg bg-[#08070C] p-2.5 font-mono text-[11px] text-[#C4B5FD]">
                    {JSON.stringify(detail.matching_attributes, null, 2)}
                  </pre>
                </div>

                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/35 p-4 space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    Score Components
                  </div>
                  <pre className="max-h-40 overflow-auto rounded-lg bg-[#08070C] p-2.5 font-mono text-[11px] text-[#96919F]">
                    {JSON.stringify(
                      {
                        support_points: detail.score_components?.support_points,
                        penalty_points: detail.score_components?.penalty_points,
                        net_support_score: detail.score_components?.net_support_score,
                        independent_sources: detail.score_components?.independent_sources,
                        warning_types: detail.score_components?.warning_types,
                      },
                      null,
                      2
                    )}
                  </pre>
                </div>
              </div>

              {/* Linked False-Link Warnings */}
              {detail.warnings?.length > 0 && (
                <div className="space-y-2.5">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-[#F5B942]">
                    Potential False-Link Warnings ({detail.warnings.length})
                  </h3>
                  <div className="space-y-2">
                    {detail.warnings.map((w) => (
                      <div
                        key={w.id}
                        className="rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-3.5 text-xs space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-[#F5B942]">
                            <AlertTriangle className="h-3.5 w-3.5" />
                            {w.warning_type}
                          </span>
                          <span className="rounded border border-[#F59E0B]/45 px-2 py-0.5 text-[10px] font-semibold text-[#F5B942]">
                            {w.severity} SEVERITY
                          </span>
                        </div>
                        <p className="text-[#F5F3F7]">{w.reason}</p>
                        <p className="text-[#96919F]">
                          <strong>Recommended Review:</strong> {w.recommended_review}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Evidence Traceability */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-[#96919F]">
                    Supporting Evidence Traceability ({detail.supporting_evidence?.length || 0})
                  </h3>
                  <Link
                    to={`/evidence?investigationId=${detail.investigation_id}`}
                    className="inline-flex items-center gap-1 text-xs font-medium text-[#A855F7] hover:text-[#D946EF]"
                  >
                    <Database className="h-3.5 w-3.5" />
                    <span>Open Evidence Ledger</span>
                  </Link>
                </div>

                <div className="space-y-2.5">
                  {detail.supporting_evidence?.map((ev) => (
                    <div
                      key={ev.id}
                      className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3.5 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-bold text-[#C4B5FD]">
                            EV-{String(ev.id).padStart(4, "0")}
                          </span>
                          <span className="rounded border border-[#303039] bg-[#17151B] px-2 py-0.5 font-mono text-[10px] text-[#96919F]">
                            {ev.evidence_type} • {ev.source_name}
                          </span>
                        </div>
                        <IntegrityBadge status={ev.integrity_status} />
                      </div>

                      <div className="font-mono text-xs text-[#F5F3F7] break-all">
                        {ev.original_indicator}
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#96919F]">
                        <span className="inline-flex items-center gap-1 truncate max-w-[260px]">
                          <ExternalLink className="h-3 w-3 shrink-0 text-[#A855F7]" />
                          <span className="truncate font-mono">{ev.source_reference}</span>
                        </span>
                        <span className="inline-flex items-center gap-1 font-mono">
                          <Clock className="h-3 w-3 text-[#A855F7]" />
                          {new Date(ev.collected_at_utc).toISOString()}
                        </span>
                      </div>

                      <div className="font-mono text-[10px] text-[#96919F] break-all">
                        SHA-256: {ev.content_hash}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Analyst Review Governance Controls */}
              <div className="rounded-2xl border border-[#303039] bg-[#241D2B]/45 p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[#F5F3F7]">
                    Analyst Review Governance
                  </div>
                  <span className="rounded border border-[#303039] bg-[#08070C] px-2 py-0.5 text-[11px] font-medium text-[#C4B5FD]">
                    Status: {detail.review_status}
                  </span>
                </div>

                {detail.reviewer && (
                  <p className="text-[11px] text-[#96919F]">
                    Last reviewed by{" "}
                    <strong className="text-[#F5F3F7]">{detail.reviewer.full_name}</strong>{" "}
                    at{" "}
                    <span className="font-mono">
                      {detail.reviewed_at ? new Date(detail.reviewed_at).toISOString() : "—"}
                    </span>
                    {detail.review_notes ? ` — "${detail.review_notes}"` : ""}
                  </p>
                )}

                {feedback && (
                  <div
                    role="status"
                    className="flex items-center gap-2 rounded-lg border border-[#22C55E]/35 bg-[#22C55E]/10 px-3 py-2 text-xs text-[#22C55E]"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>{feedback}</span>
                  </div>
                )}

                {error && (
                  <div className="rounded-lg border border-[#EC4899]/40 bg-[#EC4899]/10 px-3 py-2 text-xs text-[#F5F3F7]">
                    {error}
                  </div>
                )}

                {canReview ? (
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => setModalAction("CONFIRMED")}
                      className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-[#22C55E]/45 bg-[#22C55E]/15 px-3.5 py-2 text-xs font-semibold text-[#22C55E] hover:bg-[#22C55E]/25 cursor-pointer"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      <span>Confirm Relationship</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setModalAction("DISMISSED_FALSE_LINK")}
                      className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-[#EC4899]/45 bg-[#EC4899]/15 px-3.5 py-2 text-xs font-semibold text-[#EC4899] hover:bg-[#EC4899]/25 cursor-pointer"
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      <span>Reject False Link</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setModalAction("NEEDS_CORROBORATION")}
                      className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25 cursor-pointer"
                    >
                      <span>Needs Corroboration</span>
                    </button>
                  </div>
                ) : (
                  <p className="text-[11px] text-[#96919F]">
                    Read-only VIEWER role cannot confirm or reject relationships.
                  </p>
                )}
              </div>

              {/* Immutable Analyst Review History */}
              <div className="space-y-2.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#96919F]">
                  <History className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>
                    Immutable Decision History ({detail.review_history?.length || 0})
                  </span>
                </div>
                {detail.review_history?.length > 0 ? (
                  <div className="space-y-2">
                    {detail.review_history.map((h) => (
                      <div
                        key={h.id}
                        className="rounded-xl border border-[#303039] bg-[#08070C]/70 p-3 text-[11px] space-y-1"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[#F5F3F7]">
                            {h.previous_review_status} → {h.new_review_status} (
                            {h.previous_confidence_label} → {h.new_confidence_label})
                          </span>
                          <span className="font-mono text-[10px] text-[#96919F]">
                            {new Date(h.reviewed_at_utc).toISOString()}
                          </span>
                        </div>
                        <p className="text-[#C4B5FD]">&ldquo;{h.reason}&rdquo;</p>
                        <div className="text-[10px] text-[#96919F]">
                          Analyst: {h.reviewer?.full_name || `User #${h.reviewer_id}`} ·
                          Calculated baseline: {h.calculated_confidence_label}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-[#96919F]">
                    No analyst review decisions recorded yet for this relationship.
                  </p>
                )}
              </div>
            </>
          )}
        </div>
      </aside>

      <ReviewGovernanceModal
        open={Boolean(modalAction)}
        targetAction={modalAction || "CONFIRMED"}
        relationship={detail}
        supportingEvidenceIds={supportingIds}
        onClose={() => setModalAction(null)}
        onSubmit={handleGovernanceSubmit}
      />
    </div>
  );
}
