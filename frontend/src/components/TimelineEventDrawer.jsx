import { Link } from "react-router-dom";
import {
  X,
  Clock,
  UserCheck,
  Database,
  FileText,
  ArrowUpRight,
  GitCompare,
  ShieldCheck,
  FolderSearch,
} from "lucide-react";
import { ConfidenceBadge } from "./ConfidenceBadge";

const CATEGORY_LABELS = {
  INVESTIGATION: "Investigation Event",
  EVIDENCE: "Evidence Ledger",
  OSINT: "Passive OSINT",
  CORRELATION: "Correlation & Review",
  ANALYST_ACTIVITY: "Analyst Activity",
};

export function TimelineEventDrawer({ detail, loading, error, onClose }) {
  if (!detail && !loading && !error) return null;

  const event = detail?.event || null;
  const investigation = detail?.investigation || null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="timeline-drawer-title"
    >
      <div
        className="fixed inset-0 bg-[#08070C]/80 backdrop-blur-sm"
        onClick={onClose}
      />

      <aside className="relative z-10 flex h-full w-full max-w-xl flex-col border-l border-[#303039] bg-[#17151B] shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              {event?.category && (
                <span className="rounded border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-[#C4B5FD]">
                  {CATEGORY_LABELS[event.category] || event.category}
                </span>
              )}
              {event?.status && (
                <span className="rounded border border-[#303039] bg-[#241D2B] px-2 py-0.5 font-mono text-[11px] text-[#F5F3F7]">
                  {event.status}
                </span>
              )}
              {event?.confidence_label && (
                <ConfidenceBadge confidence={event.confidence_label} />
              )}
            </div>
            <h2
              id="timeline-drawer-title"
              className="mt-2 text-lg font-semibold text-[#F5F3F7]"
            >
              {loading ? "Loading event details..." : event?.title || "Timeline Event"}
            </h2>
            {event?.timestamp_utc && (
              <p className="mt-1 flex items-center gap-1.5 font-mono text-xs text-[#96919F]">
                <Clock className="h-3.5 w-3.5 text-[#A855F7]" />
                {new Date(event.timestamp_utc).toISOString()}
              </p>
            )}
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close timeline event drawer"
            className="rounded-lg border border-[#303039] bg-[#241D2B] p-1.5 text-[#96919F] hover:text-[#F5F3F7]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
          {loading && (
            <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-4 text-sm text-[#96919F]">
              Retrieving authorized event record...
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 p-4 text-sm text-[#F5F3F7]">
              {error}
            </div>
          )}

          {event && (
            <>
              <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-4">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                  Event Summary
                </div>
                <p className="mt-1.5 text-sm leading-relaxed text-[#F5F3F7]">
                  {event.description}
                </p>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    <FolderSearch className="h-3.5 w-3.5 text-[#A855F7]" />
                    Investigation
                  </div>
                  <div className="mt-1 font-mono text-xs text-[#F5F3F7]">
                    {investigation?.case_reference || `INV-${event.investigation_id}`}
                  </div>
                  <div className="text-xs text-[#96919F] truncate">
                    {investigation?.case_title || "Authorized Case"}
                  </div>
                </div>

                <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    <UserCheck className="h-3.5 w-3.5 text-[#A855F7]" />
                    Actor
                  </div>
                  <div className="mt-1 text-xs font-medium text-[#F5F3F7]">
                    {event.actor_name || "System / Automated"}
                  </div>
                  <div className="font-mono text-[11px] text-[#96919F]">
                    {event.actor_id ? `User ID #${event.actor_id}` : "System actor"}
                  </div>
                </div>

                <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    <Database className="h-3.5 w-3.5 text-[#A855F7]" />
                    Source Record
                  </div>
                  <div className="mt-1 font-mono text-xs text-[#F5F3F7]">
                    {event.source_table} #{event.original_record_id}
                  </div>
                  <div className="font-mono text-[11px] text-[#96919F] truncate">
                    ID: {event.event_id}
                  </div>
                </div>

                <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    <FileText className="h-3.5 w-3.5 text-[#A855F7]" />
                    Event Type
                  </div>
                  <div className="mt-1 font-mono text-xs text-[#C4B5FD]">
                    {event.event_type}
                  </div>
                  {event.reference_label && (
                    <div className="font-mono text-[11px] text-[#96919F] truncate">
                      Ref: {event.reference_label}
                    </div>
                  )}
                </div>
              </div>

              {(event.related_evidence_ids?.length > 0 ||
                event.related_correlation_id ||
                event.related_report_id) && (
                <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-4 space-y-2">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    <GitCompare className="h-3.5 w-3.5 text-[#A855F7]" />
                    Linked Investigation Records
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {(event.related_evidence_ids || []).map((eid) => (
                      <Link
                        key={eid}
                        to={`/evidence?investigationId=${event.investigation_id}&evidenceId=${eid}`}
                        className="inline-flex items-center gap-1 rounded-lg border border-[#8B5CF6]/40 bg-[#8B5CF6]/10 px-2.5 py-1 font-mono text-xs text-[#C4B5FD] hover:bg-[#8B5CF6]/20"
                      >
                        EV-{String(eid).padStart(4, "0")}
                        <ArrowUpRight className="h-3 w-3" />
                      </Link>
                    ))}
                    {event.related_correlation_id && (
                      <Link
                        to={`/correlations?investigationId=${event.investigation_id}&relationshipId=${event.related_correlation_id}`}
                        className="inline-flex items-center gap-1 rounded-lg border border-[#D946EF]/40 bg-[#D946EF]/10 px-2.5 py-1 font-mono text-xs text-[#F5D0FE] hover:bg-[#D946EF]/20"
                      >
                        CORR-{event.related_correlation_id}
                        <ArrowUpRight className="h-3 w-3" />
                      </Link>
                    )}
                    {event.related_report_id && (
                      <Link
                        to={`/investigations/${event.investigation_id}/reports/${event.related_report_id}`}
                        className="inline-flex items-center gap-1 rounded-lg border border-[#22C55E]/40 bg-[#22C55E]/10 px-2.5 py-1 font-mono text-xs text-[#86EFAC] hover:bg-[#22C55E]/20"
                      >
                        RPT-{event.related_report_id}
                        <ArrowUpRight className="h-3 w-3" />
                      </Link>
                    )}
                  </div>
                </div>
              )}

              {event.source_references?.length > 0 && (
                <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-4 space-y-2">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    <ShieldCheck className="h-3.5 w-3.5 text-[#22C55E]" />
                    Source References
                  </div>
                  <ul className="space-y-1 font-mono text-xs text-[#F5F3F7] break-all">
                    {event.source_references.map((ref, idx) => (
                      <li key={idx} className="rounded bg-[#17151B] px-2.5 py-1.5 border border-[#303039]/70">
                        {ref}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {event.metadata && Object.keys(event.metadata).length > 0 && (
                <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-4 space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                    Persisted Record Metadata
                  </div>
                  <dl className="grid grid-cols-1 gap-2 text-xs">
                    {Object.entries(event.metadata).map(([key, val]) => (
                      <div
                        key={key}
                        className="flex flex-col gap-0.5 rounded-lg border border-[#303039]/60 bg-[#17151B] px-3 py-2"
                      >
                        <dt className="font-mono text-[11px] text-[#96919F]">{key}</dt>
                        <dd className="font-mono text-xs text-[#F5F3F7] break-all">
                          {typeof val === "object" && val !== null
                            ? JSON.stringify(val)
                            : String(val ?? "—")}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              )}
            </>
          )}
        </div>

        {event?.navigation?.available && event?.navigation?.route && (
          <div className="border-t border-[#303039] bg-[#241D2B]/40 px-6 py-4 flex justify-end">
            <Link
              to={event.navigation.route}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#D946EF] px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-[#8B5CF6]/20 hover:opacity-95"
            >
              <span>{event.navigation.label}</span>
              <ArrowUpRight className="h-4 w-4" />
            </Link>
          </div>
        )}
      </aside>
    </div>
  );
}
