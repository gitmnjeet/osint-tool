import { useState } from "react";
import { Link } from "react-router-dom";
import {
  X,
  Copy,
  Check,
  ExternalLink,
  Clock,
  User,
  Hash,
  GitCompare,
  FileCode2,
  AlertTriangle,
} from "lucide-react";
import { IntegrityBadge } from "./IntegrityBadge";
import { ConfidenceBadge } from "./ConfidenceBadge";
import { LookupStatusBadge } from "./LookupStatusBadge";

function HashField({ label, value, copiedKey, onCopy, fieldKey }) {
  return (
    <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-3.5 space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
          <Hash className="h-3 w-3 text-[#A855F7]" />
          {label}
        </span>
        <button
          type="button"
          onClick={() => onCopy(value, fieldKey)}
          className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-[11px] font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/50 cursor-pointer"
        >
          {copiedKey === fieldKey ? (
            <>
              <Check className="h-3 w-3 text-[#22C55E]" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <div className="break-all font-mono text-[11px] text-[#C4B5FD]">{value}</div>
    </div>
  );
}

export function EvidenceDetailDrawer({
  evidence,
  linkedCorrelations = [],
  onInspectRawResponse,
  onClose,
}) {
  const [copiedKey, setCopiedKey] = useState("");

  if (!evidence) return null;

  const handleCopy = async (text, key) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(""), 1600);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="evidence-drawer-title"
    >
      <div
        className="fixed inset-0 bg-[#08070C]/80 backdrop-blur-sm"
        onClick={onClose}
      />

      <aside className="relative z-10 flex h-full w-full max-w-xl flex-col border-l border-[#303039] bg-[#17151B] shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
                EV-{String(evidence.id).padStart(4, "0")}
              </span>
              <IntegrityBadge status={evidence.integrity_status} />
              <LookupStatusBadge
                status={evidence.lookup_status}
                recordCategory={evidence.record_category}
              />
            </div>
            <h2
              id="evidence-drawer-title"
              className="mt-1.5 text-lg font-bold text-[#F5F3F7] truncate"
            >
              {evidence.original_indicator}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close evidence drawer"
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {evidence.record_category === "FAILED_LOOKUP" && (
            <div className="flex items-start gap-2.5 rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-3.5 text-xs text-[#F5B942]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <div className="font-semibold">Unsuccessful OSINT Lookup Telemetry</div>
                <p className="mt-0.5 text-[11px] text-[#F5F3F7]/85">
                  This failed lookup record is preserved for audit completeness. It does not indicate that the indicator is safe or malicious and is excluded from automatic correlation and confidence promotion.
                </p>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3.5">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
                Source &amp; Type
              </div>
              <div className="mt-1 font-mono text-xs font-semibold text-[#F5F3F7]">
                {evidence.source_name} • {evidence.evidence_type}
              </div>
            </div>

            <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
                <User className="h-3.5 w-3.5 text-[#A855F7]" />
                Collected By
              </div>
              <div className="mt-1 text-xs font-semibold text-[#F5F3F7] truncate">
                {evidence.collector?.full_name || `User #${evidence.created_by}`}
              </div>
            </div>

            <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3.5 sm:col-span-2">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
                <Clock className="h-3.5 w-3.5 text-[#A855F7]" />
                Collection Timestamp (UTC)
              </div>
              <div className="mt-1 font-mono text-xs text-[#F5F3F7]">
                {new Date(evidence.collected_at_utc).toISOString()}
              </div>
            </div>

            <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3.5 sm:col-span-2">
              <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
                <ExternalLink className="h-3.5 w-3.5 text-[#A855F7]" />
                Source Reference
              </div>
              <div className="mt-1 break-all font-mono text-xs text-[#F5F3F7]">
                {evidence.source_reference}
              </div>
            </div>
          </div>

          <div className="space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#96919F]">
              SHA-256 Hash Chain Proofs
            </h3>
            <HashField
              label="Content Hash (SHA-256)"
              value={evidence.content_hash}
              copiedKey={copiedKey}
              onCopy={handleCopy}
              fieldKey="content"
            />
            <HashField
              label="Previous Chain Hash"
              value={evidence.previous_chain_hash}
              copiedKey={copiedKey}
              onCopy={handleCopy}
              fieldKey="previous"
            />
            <HashField
              label="Current Chain Hash"
              value={evidence.chain_hash}
              copiedKey={copiedKey}
              onCopy={handleCopy}
              fieldKey="chain"
            />
            {evidence.raw_response_sha256 && (
              <HashField
                label="Original Response SHA-256"
                value={evidence.raw_response_sha256}
                copiedKey={copiedKey}
                onCopy={handleCopy}
                fieldKey="raw"
              />
            )}
          </div>

          {evidence.has_raw_response && onInspectRawResponse && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#8B5CF6]/35 bg-[#241D2B]/45 px-4 py-3 text-xs">
              <div>
                <div className="font-semibold text-[#F5F3F7]">
                  Preserved Original Upstream Response ({evidence.raw_response_format || "RAW"})
                </div>
                <div className="text-[11px] text-[#96919F]">
                  Stored separately from normalized JSON with secret redaction.
                </div>
              </div>
              <button
                type="button"
                onClick={() => onInspectRawResponse(evidence)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#8B5CF6]/50 bg-[#8B5CF6]/20 px-3 py-1.5 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/30 cursor-pointer"
              >
                <FileCode2 className="h-3.5 w-3.5 text-[#A855F7]" />
                <span>View Original Response</span>
              </button>
            </div>
          )}

          <div className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#96919F]">
              Canonical Normalized Payload
            </h3>
            <pre className="max-h-72 overflow-auto rounded-xl border border-[#303039] bg-[#08070C] p-3.5 font-mono text-[11px] leading-relaxed text-[#F5F3F7]">
              {JSON.stringify(evidence.normalized_data, null, 2)}
            </pre>
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#96919F]">
                <GitCompare className="h-3.5 w-3.5 text-[#A855F7]" />
                Linked Confidence &amp; Review Decisions ({linkedCorrelations.length})
              </h3>
              <Link
                to={`/correlations?investigationId=${evidence.investigation_id}`}
                className="text-[11px] font-medium text-[#A855F7] hover:text-[#D946EF]"
              >
                Open Correlations →
              </Link>
            </div>
            {linkedCorrelations.length === 0 ? (
              <div className="rounded-xl border border-dashed border-[#303039] bg-[#08070C]/55 p-3 text-[11px] text-[#96919F]">
                No correlation relationships currently cite EV-{String(evidence.id).padStart(4, "0")}.
              </div>
            ) : (
              <div className="space-y-2">
                {linkedCorrelations.map((corr) => (
                  <div
                    key={corr.id}
                    className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3 space-y-1.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-[#C4B5FD]">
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
                    <div className="text-[11px] text-[#F5F3F7]">
                      {corr.source_indicator} → {corr.target_indicator}
                    </div>
                    {corr.confidence_explanation && (
                      <p className="text-[11px] text-[#96919F]">
                        {corr.confidence_explanation}
                      </p>
                    )}
                    <div className="flex flex-wrap items-center gap-2 pt-1 text-[10px] text-[#96919F]">
                      <span className="rounded border border-[#303039] bg-[#17151B] px-2 py-0.5 font-semibold text-[#F5F3F7]">
                        Review: {corr.review_status}
                      </span>
                      {corr.reviewer?.full_name && (
                        <span>Reviewer: {corr.reviewer.full_name}</span>
                      )}
                      {corr.reviewed_at && (
                        <span className="font-mono">
                          {new Date(corr.reviewed_at).toISOString()}
                        </span>
                      )}
                    </div>
                    {corr.review_notes && (
                      <div className="rounded-lg border border-[#303039] bg-[#08070C]/60 px-2.5 py-1.5 text-[11px] text-[#F5F3F7]">
                        Reason: {corr.review_notes}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-xl border border-[#8B5CF6]/30 bg-[#241D2B]/50 p-3.5 text-[11px] leading-relaxed text-[#96919F]">
            Hash chaining detects unauthorized edits or missing links when verified
            against a trusted checkpoint; it does not make storage physically immutable.
          </div>
        </div>
      </aside>
    </div>
  );
}
