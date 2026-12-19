import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  X,
  Copy,
  Check,
  AlertTriangle,
  ExternalLink,
  ShieldAlert,
  Loader2,
  GitCompare,
  FileText,
  Clock,
  ArrowRight,
  Lock,
  CheckCircle2,
  XCircle,
  History,
} from "lucide-react";
import { ConfidenceBadge } from "../ConfidenceBadge";
import { ReviewGovernanceModal } from "../ReviewGovernanceModal";
import { NODE_TYPE_META } from "./graphConstants";

export function GraphDetailDrawer({
  investigationId,
  selectedType,
  nodeData,
  nodeEvidenceDetails,
  nodeEvidenceLoading,
  edgeDetail,
  edgeLoading,
  allNodesMap,
  allWarnings,
  canEdit,
  onSelectNodeById,
  onSubmitReview,
  onClose,
}) {
  const [activeEvidenceIdx, setActiveEvidenceIdx] = useState(0);
  const [copiedHash, setCopiedHash] = useState(false);
  const [modalAction, setModalAction] = useState(null);
  const [reviewFeedback, setReviewFeedback] = useState("");
  const [reviewError, setReviewError] = useState("");

  useEffect(() => {
    setActiveEvidenceIdx(0);
    setCopiedHash(false);
  }, [nodeData?.id]);

  useEffect(() => {
    if (edgeDetail) {
      setModalAction(null);
      setReviewFeedback("");
      setReviewError("");
    }
  }, [edgeDetail]);

  if (!selectedType) return null;

  const handleCopy = async (value) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const handleGovernanceSubmit = async ({ reviewStatus, reviewNotes }) => {
    if (!edgeDetail || !canEdit) return;
    setReviewFeedback("");
    setReviewError("");
    await onSubmitReview(edgeDetail.id, { reviewStatus, reviewNotes });
    setReviewFeedback(
      reviewStatus === "CONFIRMED"
        ? "Relationship confirmed and recorded in immutable audit history."
        : reviewStatus === "DISMISSED_FALSE_LINK"
          ? "Relationship rejected as false link and retained in audit history."
          : "Analyst decision saved."
    );
  };

  // Render Node Detail Panel
  if (selectedType === "node" && nodeData) {
    const meta = NODE_TYPE_META[nodeData.nodeType] || NODE_TYPE_META.EVIDENCE_RECORD;
    const { Icon } = meta;
    const currentEvidence =
      nodeEvidenceDetails && nodeEvidenceDetails.length > 0
        ? nodeEvidenceDetails[Math.min(activeEvidenceIdx, nodeEvidenceDetails.length - 1)]
        : null;

    const nodeWarnings = (allWarnings || []).filter((w) =>
      (w.affected_evidence_ids || []).some((id) =>
        (nodeData.evidenceIds || []).includes(id)
      )
    );

    return (
      <aside className="ts-glass-card flex h-full flex-col rounded-2xl p-4 sm:p-5">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] pb-3.5">
          <div className="min-w-0">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${meta.badgeClass}`}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{meta.label} Node</span>
            </span>
            <h3
              title={nodeData.indicatorValue}
              className="mt-2 truncate font-mono text-sm font-bold text-[#F5F3F7]"
            >
              {nodeData.indicatorValue}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close detail panel"
            className="rounded-lg border border-[#303039] bg-[#241D2B] p-1.5 text-[#96919F] transition hover:text-[#F5F3F7]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 flex-1 space-y-4 overflow-y-auto pr-1 text-xs">
          {/* Normalized Value & Confidence */}
          <div className="rounded-xl border border-[#303039] bg-[#241D2B]/60 p-3 space-y-2">
            <div>
              <div className="text-[11px] text-[#96919F]">Normalized Value</div>
              <div className="mt-0.5 break-all font-mono text-[#F5F3F7]">
                {nodeData.normalizedValue}
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <span className="text-[#96919F]">
                Aggregated Evidence: <strong className="text-[#F5F3F7]">{nodeData.evidenceCount}</strong>
              </span>
              {nodeData.confidence && <ConfidenceBadge confidence={nodeData.confidence} />}
            </div>
          </div>

          {/* Evidence Record Switcher if multiple records exist on this node */}
          {nodeEvidenceLoading ? (
            <div className="flex items-center gap-2 rounded-xl border border-[#303039] bg-[#08070C]/60 p-4 text-[#96919F]">
              <Loader2 className="h-4 w-4 animate-spin text-[#8B5CF6]" />
              <span>Loading evidence ledger details...</span>
            </div>
          ) : currentEvidence ? (
            <div className="space-y-3 rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-[#F5F3F7]">
                  <FileText className="h-3.5 w-3.5 text-[#A855F7]" />
                  Evidence #{currentEvidence.id}
                </span>
                {nodeEvidenceDetails.length > 1 && (
                  <div className="flex flex-wrap gap-1">
                    {nodeEvidenceDetails.map((ev, idx) => (
                      <button
                        key={ev.id}
                        type="button"
                        onClick={() => setActiveEvidenceIdx(idx)}
                        className={`rounded-md px-2 py-0.5 text-[10px] font-semibold transition ${
                          idx === activeEvidenceIdx
                            ? "bg-[#8B5CF6] text-white"
                            : "bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7]"
                        }`}
                      >
                        #{ev.id}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 gap-2.5 text-[11px]">
                <div>
                  <span className="text-[#96919F]">Original Indicator:</span>
                  <div className="mt-0.5 break-all font-mono text-[#F5F3F7]">
                    {currentEvidence.original_indicator}
                  </div>
                </div>
                <div>
                  <span className="text-[#96919F]">Source Name:</span>
                  <div className="mt-0.5 font-medium uppercase text-[#C4B5FD]">
                    {currentEvidence.source_name}
                  </div>
                </div>
                <div>
                  <span className="text-[#96919F]">Source Reference:</span>
                  <div className="mt-0.5 break-all text-[#F5F3F7]">
                    {currentEvidence.source_reference || "Not provided"}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 text-[#96919F]">
                  <Clock className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>UTC: {new Date(currentEvidence.collected_at_utc).toISOString()}</span>
                </div>
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#96919F]">SHA-256 Content Hash:</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(currentEvidence.content_hash)}
                      className="inline-flex items-center gap-1 text-[10px] font-medium text-[#A855F7] hover:text-[#D946EF]"
                    >
                      {copiedHash ? (
                        <>
                          <Check className="h-3 w-3 text-[#22C55E]" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" />
                          Copy Hash
                        </>
                      )}
                    </button>
                  </div>
                  <div className="mt-1 break-all rounded-lg border border-[#303039] bg-[#17151B] p-2 font-mono text-[10px] text-[#96919F]">
                    {currentEvidence.content_hash}
                  </div>
                </div>
              </div>

              <Link
                to={`/evidence?investigationId=${investigationId}`}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3 py-2 text-xs font-semibold text-[#F5F3F7] transition hover:bg-[#8B5CF6]/25"
              >
                <span>Open Evidence Ledger</span>
                <ExternalLink className="h-3.5 w-3.5" />
              </Link>
            </div>
          ) : null}

          {/* Related Nodes */}
          <div className="space-y-2">
            <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
              Connected Nodes ({nodeData.relatedNodeIds?.length || 0})
            </h4>
            {nodeData.relatedNodeIds?.length > 0 ? (
              <div className="space-y-1.5">
                {nodeData.relatedNodeIds.map((relId) => {
                  const target = allNodesMap?.get(relId);
                  return (
                    <button
                      key={relId}
                      type="button"
                      onClick={() => onSelectNodeById(relId)}
                      className="flex w-full items-center justify-between gap-2 rounded-xl border border-[#303039] bg-[#241D2B]/55 px-3 py-2 text-left transition hover:border-[#8B5CF6]"
                    >
                      <span className="truncate font-mono text-[11px] text-[#F5F3F7]">
                        {target?.data?.indicatorValue || relId}
                      </span>
                      <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#A855F7]" />
                    </button>
                  );
                })}
              </div>
            ) : (
              <p className="rounded-xl border border-[#303039] bg-[#08070C]/50 p-3 text-[11px] text-[#96919F]">
                No filtered correlation relationships connected to this indicator.
              </p>
            )}
          </div>

          {/* Related Warnings */}
          {nodeWarnings.length > 0 && (
            <div className="space-y-2">
              <h4 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#F5B942]">
                <AlertTriangle className="h-3.5 w-3.5" />
                <span>Related Warnings ({nodeWarnings.length})</span>
              </h4>
              {nodeWarnings.map((w) => (
                <div
                  key={w.id}
                  className="rounded-xl border border-[#F5B942]/35 bg-[#F59E0B]/10 p-3 text-[11px]"
                >
                  <div className="flex items-center justify-between gap-2 font-semibold text-[#F5B942]">
                    <span>{w.warning_type}</span>
                    <span>{w.severity}</span>
                  </div>
                  <p className="mt-1 text-[#F5F3F7]">{w.reason}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </aside>
    );
  }

  // Render Edge (Correlation Relationship) Detail Panel
  return (
    <aside className="ts-glass-card flex h-full flex-col rounded-2xl p-4 sm:p-5">
      <div className="flex items-start justify-between gap-3 border-b border-[#303039] pb-3.5">
        <div className="min-w-0">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[#C4B5FD]">
            <GitCompare className="h-3.5 w-3.5" />
            <span>Relationship Detail</span>
          </span>
          <h3 className="mt-2 text-sm font-bold text-[#F5F3F7]">
            {edgeDetail?.rule_name || "Loading correlation..."}
          </h3>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close detail panel"
          className="rounded-lg border border-[#303039] bg-[#241D2B] p-1.5 text-[#96919F] transition hover:text-[#F5F3F7]"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {edgeLoading || !edgeDetail ? (
        <div className="flex flex-1 items-center justify-center gap-2 py-10 text-xs text-[#96919F]">
          <Loader2 className="h-4 w-4 animate-spin text-[#8B5CF6]" />
          <span>Loading correlation traceability...</span>
        </div>
      ) : (
        <div className="mt-4 flex-1 space-y-4 overflow-y-auto pr-1 text-xs">
          <div className="rounded-xl border border-[#8B5CF6]/35 bg-[#241D2B]/60 p-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <ConfidenceBadge
                confidence={
                  edgeDetail.effective_confidence_label || edgeDetail.confidence_label
                }
              />
              <span className="font-mono text-[11px] text-[#96919F]">
                {edgeDetail.rule_id}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2 text-[10px]">
              <div className="rounded-lg bg-[#08070C]/60 px-2 py-1.5">
                <span className="text-[#96919F]">Calculated: </span>
                <strong className="text-[#F5F3F7]">{edgeDetail.confidence_label}</strong>
              </div>
              <div className="rounded-lg bg-[#08070C]/60 px-2 py-1.5">
                <span className="text-[#96919F]">Providers: </span>
                <strong className="text-[#F5F3F7]">{edgeDetail.corroboration_count ?? 0}</strong>
              </div>
              <div className="rounded-lg bg-[#08070C]/60 px-2 py-1.5">
                <span className="text-[#96919F]">Freshness: </span>
                <strong className="text-[#F5F3F7]">{edgeDetail.freshness_status}</strong>
              </div>
              <div className="rounded-lg bg-[#08070C]/60 px-2 py-1.5">
                <span className="text-[#96919F]">Conflicts: </span>
                <strong className="text-[#F5F3F7]">{edgeDetail.conflict_status}</strong>
              </div>
            </div>
            {edgeDetail.confidence_explanation?.length > 0 && (
              <ul className="list-disc space-y-1 pl-4 text-[11px] text-[#F5F3F7]">
                {edgeDetail.confidence_explanation.map((line, idx) => (
                  <li key={idx}>{line}</li>
                ))}
              </ul>
            )}
          </div>

          {/* Explanation */}
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5 space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
              Explanation
            </div>
            <p className="leading-relaxed text-[#F5F3F7]">{edgeDetail.explanation}</p>
          </div>

          {/* Matching Attributes */}
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5 space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
              Matching Attributes
            </div>
            <pre className="overflow-x-auto rounded-lg bg-[#17151B] p-2.5 font-mono text-[11px] text-[#C4B5FD]">
              {JSON.stringify(edgeDetail.matching_attributes || {}, null, 2)}
            </pre>
          </div>

          {/* Score Components */}
          <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5 space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
              Confidence Score Components
            </div>
            <div className="grid grid-cols-2 gap-2 text-[11px]">
              <div className="rounded-lg bg-[#241D2B]/60 p-2">
                <span className="text-[#96919F]">Sources: </span>
                <strong className="text-[#F5F3F7]">
                  {edgeDetail.score_components?.independent_source_count ?? 0}
                </strong>
              </div>
              <div className="rounded-lg bg-[#241D2B]/60 p-2">
                <span className="text-[#96919F]">Attributes: </span>
                <strong className="text-[#F5F3F7]">
                  {edgeDetail.score_components?.matching_attribute_count ?? 0}
                </strong>
              </div>
              <div className="rounded-lg bg-[#241D2B]/60 p-2">
                <span className="text-[#96919F]">Support: </span>
                <strong className="text-[#22C55E]">
                  +{edgeDetail.score_components?.support_points ?? 0}
                </strong>
              </div>
              <div className="rounded-lg bg-[#241D2B]/60 p-2">
                <span className="text-[#96919F]">Penalties: </span>
                <strong className="text-[#F5B942]">
                  -{edgeDetail.score_components?.penalty_points ?? 0}
                </strong>
              </div>
            </div>
            {edgeDetail.score_components?.rationale && (
              <p className="text-[11px] text-[#96919F]">
                {edgeDetail.score_components.rationale}
              </p>
            )}
          </div>

          {/* Supporting Evidence Traceability */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                Supporting Evidence ({edgeDetail.supporting_evidence?.length || 0})
              </span>
              <Link
                to={`/evidence?investigationId=${investigationId}`}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-[#A855F7] hover:text-[#D946EF]"
              >
                <span>Evidence Ledger</span>
                <ExternalLink className="h-3 w-3" />
              </Link>
            </div>
            {(edgeDetail.supporting_evidence || []).map((ev) => (
              <div
                key={ev.id}
                className="rounded-xl border border-[#303039] bg-[#241D2B]/55 p-3 text-[11px]"
              >
                <div className="flex items-center justify-between gap-2 font-semibold text-[#F5F3F7]">
                  <span>
                    Evidence #{ev.id} · {ev.source_name}
                  </span>
                  <span className="rounded bg-[#08070C] px-1.5 py-0.5 text-[10px] text-[#22C55E]">
                    {ev.integrity_status}
                  </span>
                </div>
                <div className="mt-1 break-all font-mono text-[#C4B5FD]">
                  {ev.original_indicator}
                </div>
                <div className="mt-1 break-all text-[#96919F]">
                  Ref: {ev.source_reference || "None"}
                </div>
              </div>
            ))}
          </div>

          {/* False-Link Warnings */}
          {edgeDetail.warnings?.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#F5B942]">
                <AlertTriangle className="h-3.5 w-3.5" />
                <span>False-Link Warnings ({edgeDetail.warnings.length})</span>
              </div>
              {edgeDetail.warnings.map((w) => (
                <div
                  key={w.id}
                  className="rounded-xl border border-[#F5B942]/40 bg-[#F59E0B]/10 p-3 text-[11px]"
                >
                  <div className="flex items-center justify-between font-semibold text-[#F5B942]">
                    <span>{w.warning_type}</span>
                    <span>{w.severity}</span>
                  </div>
                  <p className="mt-1 text-[#F5F3F7]">{w.reason}</p>
                  <p className="mt-1 text-[#96919F]">{w.recommended_review}</p>
                </div>
              ))}
            </div>
          )}

          {/* Evidentiary Limitations */}
          <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3 text-[11px] text-[#96919F]">
            <div className="mb-1 flex items-center gap-1.5 font-semibold text-[#F5F3F7]">
              <ShieldAlert className="h-3.5 w-3.5 text-[#D946EF]" />
              <span>Evidentiary Limitations</span>
            </div>
            <p className="leading-relaxed">{edgeDetail.limitations}</p>
          </div>

          {/* Analyst Confirm / Reject & Review Governance */}
          <div className="space-y-2.5 rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[#F5F3F7]">
                Analyst Confirm / Reject Governance
              </span>
              {!canEdit && (
                <span className="inline-flex items-center gap-1 text-[10px] text-[#96919F]">
                  <Lock className="h-3 w-3" /> Read-only (VIEWER)
                </span>
              )}
            </div>

            <div className="text-[11px] text-[#96919F]">
              Status: <strong className="text-[#F5F3F7]">{edgeDetail.review_status}</strong>
              {edgeDetail.review_notes ? ` — "${edgeDetail.review_notes}"` : ""}
            </div>

            {canEdit && (
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setModalAction("CONFIRMED")}
                  className="inline-flex min-h-[36px] items-center justify-center gap-1.5 rounded-xl border border-[#22C55E]/45 bg-[#22C55E]/15 px-3 py-1.5 text-[11px] font-semibold text-[#22C55E] transition hover:bg-[#22C55E]/25 cursor-pointer"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>Confirm Link</span>
                </button>
                <button
                  type="button"
                  onClick={() => setModalAction("DISMISSED_FALSE_LINK")}
                  className="inline-flex min-h-[36px] items-center justify-center gap-1.5 rounded-xl border border-[#EC4899]/45 bg-[#EC4899]/15 px-3 py-1.5 text-[11px] font-semibold text-[#EC4899] transition hover:bg-[#EC4899]/25 cursor-pointer"
                >
                  <XCircle className="h-3.5 w-3.5" />
                  <span>Reject False Link</span>
                </button>
              </div>
            )}

            {reviewFeedback && (
              <p role="status" className="text-[11px] text-[#22C55E]">
                {reviewFeedback}
              </p>
            )}
            {reviewError && (
              <p role="alert" className="text-[11px] text-[#EC4899]">
                {reviewError}
              </p>
            )}
          </div>

          {/* Immutable Decision History */}
          {edgeDetail.review_history?.length > 0 && (
            <div className="space-y-2 rounded-xl border border-[#303039] bg-[#08070C]/60 p-3.5">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                <History className="h-3.5 w-3.5 text-[#A855F7]" />
                <span>Review History ({edgeDetail.review_history.length})</span>
              </div>
              {edgeDetail.review_history.map((h) => (
                <div
                  key={h.id}
                  className="rounded-lg border border-[#303039] bg-[#17151B] p-2.5 text-[10px] space-y-1"
                >
                  <div className="font-semibold text-[#F5F3F7]">
                    {h.previous_review_status} → {h.new_review_status} (
                    {h.new_confidence_label})
                  </div>
                  <div className="text-[#C4B5FD]">&ldquo;{h.reason}&rdquo;</div>
                  <div className="text-[#96919F]">
                    {h.reviewer?.full_name || `User #${h.reviewer_id}`} ·{" "}
                    {new Date(h.reviewed_at_utc).toISOString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <ReviewGovernanceModal
        open={Boolean(modalAction)}
        targetAction={modalAction || "CONFIRMED"}
        relationship={edgeDetail}
        supportingEvidenceIds={Array.from(
          new Set([
            ...(edgeDetail?.source_evidence_ids || []),
            ...(edgeDetail?.target_evidence_ids || []),
          ])
        ).sort((a, b) => a - b)}
        onClose={() => setModalAction(null)}
        onSubmit={handleGovernanceSubmit}
      />
    </aside>
  );
}
