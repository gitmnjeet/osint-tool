import { useEffect, useState } from "react";
import {
  X,
  CheckCircle2,
  XCircle,
  AlertCircle,
  Database,
  Loader2,
  ShieldAlert,
} from "lucide-react";
import { ConfidenceBadge } from "./ConfidenceBadge";

const MIN_NON_WHITESPACE_CHARS = 10;

const ACTION_CONFIG = {
  CONFIRMED: {
    title: "Confirm Relationship",
    subtitle:
      "Confirm this technical relationship within available evidence (effective classification becomes VERIFIED).",
    buttonLabel: "Confirm Relationship",
    accentClass:
      "border-[#22C55E]/50 bg-[#22C55E]/20 text-[#22C55E] hover:bg-[#22C55E]/30",
    Icon: CheckCircle2,
  },
  DISMISSED_FALSE_LINK: {
    title: "Reject Relationship as False Link",
    subtitle:
      "Dismiss as false/coincidental link. The relationship and original evidence remain preserved for auditability.",
    buttonLabel: "Reject Relationship",
    accentClass:
      "border-[#EC4899]/50 bg-[#EC4899]/20 text-[#EC4899] hover:bg-[#EC4899]/30",
    Icon: XCircle,
  },
  NEEDS_CORROBORATION: {
    title: "Flag for Additional Corroboration",
    subtitle:
      "Mark this relationship as requiring additional independent technical sources.",
    buttonLabel: "Save Decision",
    accentClass:
      "border-[#8B5CF6]/50 bg-[#8B5CF6]/20 text-[#F5F3F7] hover:bg-[#8B5CF6]/30",
    Icon: AlertCircle,
  },
};

export function countNonWhitespace(text) {
  return (text || "").replace(/\s+/g, "").length;
}

export function ReviewGovernanceModal({
  open,
  targetAction = "CONFIRMED",
  relationship,
  supportingEvidenceIds = [],
  onClose,
  onSubmit,
}) {
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (open) {
      setReason("");
      setError("");
      setSubmitting(false);
    }
  }, [open, targetAction, relationship?.id]);

  if (!open || !relationship) return null;

  const cfg = ACTION_CONFIG[targetAction] || ACTION_CONFIG.CONFIRMED;
  const ActionIcon = cfg.Icon;
  const trimmed = reason.trim();
  const nonWsCount = countNonWhitespace(trimmed);
  const isValid = nonWsCount >= MIN_NON_WHITESPACE_CHARS;

  const handleFormSubmit = async (e) => {
    e.preventDefault();
    if (!isValid) {
      setError(
        `A written analyst reason of at least ${MIN_NON_WHITESPACE_CHARS} non-whitespace characters is required (currently ${nonWsCount}).`
      );
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await onSubmit({
        reviewStatus: targetAction,
        reviewNotes: trimmed,
      });
      onClose();
    } catch (err) {
      setError(err?.message || "Failed to record analyst review decision.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-[60] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="review-governance-modal-title"
    >
      <div
        className="fixed inset-0 bg-[#08070C]/85 backdrop-blur-sm"
        onClick={submitting ? undefined : onClose}
      />

      <div className="ts-glass-card relative z-10 w-full max-w-lg rounded-2xl border border-[#303039] bg-[#17151B] p-6 shadow-2xl space-y-4">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] pb-3.5">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#F5F3F7]">
              <ActionIcon className="h-4 w-4 text-[#A855F7]" />
              <h3 id="review-governance-modal-title">{cfg.title}</h3>
            </div>
            <p className="text-[11px] text-[#96919F] leading-relaxed">
              {cfg.subtitle}
            </p>
          </div>
          <button
            type="button"
            disabled={submitting}
            onClick={onClose}
            aria-label="Close review dialog"
            className="rounded-lg border border-[#303039] bg-[#241D2B] p-1.5 text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Relationship & Supporting Evidence Context */}
        <div className="rounded-xl border border-[#303039] bg-[#08070C]/70 p-3.5 space-y-2 text-xs">
          <div className="font-mono text-[#C4B5FD] break-all">
            {relationship.source_indicator} ↔ {relationship.target_indicator}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-[#96919F]">Current Label:</span>
            <ConfidenceBadge
              confidence={
                relationship.effective_confidence_label || relationship.confidence_label
              }
            />
          </div>
          <div className="flex flex-wrap items-center gap-1.5 pt-1">
            <span className="inline-flex items-center gap-1 text-[11px] text-[#96919F]">
              <Database className="h-3 w-3 text-[#A855F7]" />
              Supporting Evidence:
            </span>
            {supportingEvidenceIds.length > 0 ? (
              supportingEvidenceIds.map((eid) => (
                <span
                  key={eid}
                  className="rounded border border-[#303039] bg-[#241D2B] px-1.5 py-0.5 font-mono text-[10px] text-[#F5F3F7]"
                >
                  EV-{String(eid).padStart(4, "0")}
                </span>
              ))
            ) : (
              <span className="text-[11px] text-[#EC4899]">None linked</span>
            )}
          </div>
        </div>

        <div className="flex items-start gap-2 rounded-xl border border-[#8B5CF6]/30 bg-[#241D2B]/55 p-3 text-[11px] text-[#96919F]">
          <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#A855F7]" />
          <span>
            Verified means the relationship is confirmed within available evidence; it
            does not establish identity, ownership, guilt, or legal admissibility. All
            decisions are stored immutably in audit history.
          </span>
        </div>

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-xl border border-[#EC4899]/45 bg-[#EC4899]/10 px-3 py-2.5 text-xs text-[#F5F3F7]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleFormSubmit} className="space-y-3">
          <label className="block space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-[#F5F3F7]">
                Mandatory Written Reason *
              </span>
              <span
                className={`font-mono text-[11px] ${
                  isValid ? "text-[#22C55E]" : "text-[#F5B942]"
                }`}
              >
                {nonWsCount} / {MIN_NON_WHITESPACE_CHARS} non-whitespace chars
              </span>
            </div>
            <textarea
              rows={3}
              required
              disabled={submitting}
              maxLength={2000}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
                if (error) setError("");
              }}
              placeholder="Explain the technical evidence supporting confirmation or rejection (minimum 10 non-whitespace characters)..."
              className="w-full rounded-xl border border-[#303039] bg-[#08070C] p-3 text-xs text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none disabled:opacity-60"
            />
          </label>

          <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={submitting}
              onClick={onClose}
              className="rounded-xl border border-[#303039] bg-[#241D2B] px-4 py-2 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/50 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className={`inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border px-4 py-2 text-xs font-semibold transition disabled:opacity-50 cursor-pointer ${cfg.accentClass}`}
            >
              {submitting ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ActionIcon className="h-3.5 w-3.5" />
              )}
              <span>{submitting ? "Saving..." : cfg.buttonLabel}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
