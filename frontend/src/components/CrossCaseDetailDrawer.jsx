import { Link } from "react-router-dom";
import {
  X,
  AlertTriangle,
  ShieldAlert,
  Clock,
  FolderSearch,
  Database,
  CheckCircle2,
  GitCompare,
  Layers,
} from "lucide-react";
import { ConfidenceBadge } from "./ConfidenceBadge";

export function CrossCaseDetailDrawer({ detail, loading, error, onClose }) {
  if (!detail && !loading && !error) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="cross-case-drawer-title"
    >
      <div
        className="fixed inset-0 bg-[#08070C]/80 backdrop-blur-sm"
        onClick={onClose}
      />

      <aside className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-[#303039] bg-[#17151B] shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#C4B5FD]">
                {detail?.indicator_type || "INDICATOR"}
              </span>
              {detail?.confidence_label && (
                <ConfidenceBadge confidence={detail.confidence_label} />
              )}
              {detail?.review_status && (
                <span className="rounded border border-[#303039] bg-[#241D2B] px-2 py-0.5 text-[11px] font-semibold text-[#F5F3F7]">
                  {detail.review_status}
                </span>
              )}
            </div>
            <h2
              id="cross-case-drawer-title"
              className="mt-1.5 break-all font-mono text-base font-bold text-[#F5F3F7]"
            >
              {detail?.normalized_value || "Loading Cross-Case Details..."}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close cross-case detail drawer"
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-5 text-xs">
          {loading ? (
            <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-6 text-center text-[#96919F]">
              Loading authorized cross-case intelligence details...
            </div>
          ) : error ? (
            <div className="rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 p-4 text-[#F5F3F7]">
              {error}
            </div>
          ) : detail ? (
            <>
              <div className="rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-3.5 text-[11px] leading-relaxed text-[#F5B942]">
                {detail.ethical_limitation_note}
              </div>

              {/* Overview Stats */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3">
                  <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
                    Authorized Cases
                  </div>
                  <div className="mt-1 font-mono text-base font-bold text-[#F5F3F7]">
                    {detail.investigation_count}
                  </div>
                </div>
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3">
                  <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
                    Evidence Records
                  </div>
                  <div className="mt-1 font-mono text-base font-bold text-[#F5F3F7]">
                    {detail.supporting_evidence_count}
                  </div>
                </div>
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3">
                  <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
                    Independent Providers
                  </div>
                  <div className="mt-1 font-mono text-base font-bold text-[#C4B5FD]">
                    {detail.independent_provider_count}
                  </div>
                </div>
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3">
                  <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
                    Freshness
                  </div>
                  <div className="mt-1 font-mono text-xs font-bold text-[#F5F3F7]">
                    {detail.freshness_status}
                  </div>
                </div>
              </div>

              {/* Confidence Explanation */}
              <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-4 space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#C4B5FD]">
                  <CheckCircle2 className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>Explainable Confidence &amp; Source Reliability</span>
                </div>
                <div className="text-[11px] text-[#96919F]">
                  Reliability Tier:{" "}
                  <strong className="text-[#F5F3F7]">
                    {detail.source_reliability_category}
                  </strong>{" "}
                  • Providers:{" "}
                  <span className="font-mono text-[#F5F3F7]">
                    {(detail.underlying_providers || []).join(", ") || "Identifier only"}
                  </span>
                </div>
                <ul className="list-disc space-y-1 pl-4 text-[11px] text-[#F5F3F7]">
                  {(detail.confidence_explanation || []).map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              </div>

              {/* Warnings & Conflicts */}
              {(detail.warnings?.length > 0 || detail.conflicts?.length > 0) && (
                <div className="space-y-2.5">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#F5B942]">
                    <AlertTriangle className="h-3.5 w-3.5" />
                    <span>
                      False-Link Warnings &amp; Conflicts ({detail.warnings.length + detail.conflicts.length})
                    </span>
                  </div>
                  {detail.warnings.map((w, idx) => (
                    <div
                      key={`${w.warning_type}-${idx}`}
                      className="rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-3 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-bold text-[#F5B942]">
                          {w.warning_type}
                        </span>
                        <span className="rounded border border-[#F59E0B]/40 px-1.5 py-0.5 text-[10px] font-semibold text-[#F5B942]">
                          {w.severity}
                        </span>
                      </div>
                      <p className="text-[11px] text-[#F5F3F7]">{w.reason}</p>
                      <p className="text-[10px] text-[#96919F]">{w.recommended_review}</p>
                    </div>
                  ))}
                  {detail.conflicts.map((c, idx) => (
                    <div
                      key={`conflict-${idx}`}
                      className="rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 p-3 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] font-bold text-[#EC4899]">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          {c.conflict_type}
                        </span>
                        <span className="text-[10px] font-semibold text-[#EC4899]">
                          {c.severity}
                        </span>
                      </div>
                      <p className="text-[11px] text-[#F5F3F7]">{c.reason}</p>
                    </div>
                  ))}
                </div>
              )}

              {/* Related Authorized Investigations */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                  <FolderSearch className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>Related Authorized Investigations ({detail.investigations.length})</span>
                </div>
                <div className="space-y-2">
                  {detail.investigations.map((inv) => (
                    <div
                      key={inv.investigation_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-[#C4B5FD]">
                            {inv.case_reference}
                          </span>
                          <span className="text-[#F5F3F7] font-medium truncate">
                            {inv.case_title}
                          </span>
                        </div>
                        <div className="flex flex-wrap gap-1.5 text-[10px] text-[#96919F]">
                          <span>{inv.evidence_count} ev</span>
                          <span>• {inv.identifier_count} id</span>
                          <span>• Origins: {(inv.link_origins || []).join(", ")}</span>
                        </div>
                      </div>
                      <Link
                        to={`/investigations/${inv.investigation_id}`}
                        className="rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2.5 py-1 text-[11px] font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25"
                      >
                        Open Case →
                      </Link>
                    </div>
                  ))}
                </div>
              </div>

              {/* Supporting Evidence & Identifier References */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                  <Database className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>Supporting Evidence &amp; Identifier References ({detail.supporting_evidence.length})</span>
                </div>
                <div className="space-y-2">
                  {detail.supporting_evidence.map((ev) => (
                    <div
                      key={`${ev.record_kind}-${ev.record_id}-${ev.link_origin}`}
                      className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-3 space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-[#C4B5FD]">
                          {ev.record_kind === "EVIDENCE" ? "EV" : "ID"}-
                          {String(ev.record_id).padStart(4, "0")} • {ev.case_reference}
                        </span>
                        <span className="rounded border border-[#303039] bg-[#17151B] px-2 py-0.5 font-mono text-[10px] text-[#96919F]">
                          {ev.link_origin}
                        </span>
                      </div>
                      <div className="text-[11px] text-[#96919F]">
                        Source: <span className="text-[#F5F3F7]">{ev.source_name}</span> • Status:{" "}
                        <span className="text-[#F5F3F7]">{ev.lookup_status || "N/A"}</span> • UTC:{" "}
                        <span className="font-mono">
                          {new Date(ev.collected_at_utc).toISOString()}
                        </span>
                      </div>
                      {ev.content_hash && (
                        <div className="break-all font-mono text-[10px] text-[#96919F]">
                          SHA-256: {ev.content_hash}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Freshness Details */}
              {detail.freshness_details?.length > 0 && (
                <div className="space-y-2">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    <Clock className="h-3.5 w-3.5 text-[#A855F7]" />
                    <span>Freshness Breakdown</span>
                  </div>
                  <div className="space-y-1.5">
                    {detail.freshness_details.map((fd, idx) => (
                      <div
                        key={`fresh-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#303039] bg-[#241D2B]/30 px-3 py-2 text-[11px]"
                      >
                        <span className="font-mono text-[#C4B5FD]">
                          EV-{String(fd.evidence_id).padStart(4, "0")} ({fd.evidence_type})
                        </span>
                        <span className="text-[#96919F]">
                          {fd.freshness_status} ({fd.age_days ?? "?"}d / max {fd.aging_max_days}d)
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Existing Analyst Review Decisions */}
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                  <GitCompare className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>
                    Existing Analyst Review Decisions ({detail.analyst_review_decisions.length})
                  </span>
                </div>
                {detail.analyst_review_decisions.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-[#303039] bg-[#08070C]/50 p-3 text-[11px] text-[#96919F]">
                    No case-level analyst review decisions reference this indicator yet.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {detail.analyst_review_decisions.map((dec) => (
                      <div
                        key={dec.correlation_id}
                        className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3 space-y-1"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-[#C4B5FD]">
                            CORR-{String(dec.correlation_id).padStart(4, "0")} ({dec.case_reference})
                          </span>
                          <ConfidenceBadge confidence={dec.effective_confidence_label} />
                        </div>
                        <div className="text-[11px] text-[#F5F3F7]">
                          {dec.rule_name} • Status: <strong>{dec.review_status}</strong>
                        </div>
                        {dec.review_notes && (
                          <div className="text-[11px] text-[#96919F]">
                            Reason: {dec.review_notes}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
