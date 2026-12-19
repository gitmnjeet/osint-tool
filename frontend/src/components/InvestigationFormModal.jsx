import { useEffect, useState } from "react";
import { X, Loader2, AlertCircle } from "lucide-react";

const STATUS_OPTIONS = [
  { value: "ACTIVE", label: "Active" },
  { value: "IN_REVIEW", label: "In Review" },
  { value: "COMPLETED", label: "Completed" },
  { value: "ARCHIVED", label: "Archived" },
];

export function InvestigationFormModal({
  open,
  mode = "create",
  initialData = null,
  onClose,
  onSubmit,
}) {
  const [caseTitle, setCaseTitle] = useState("");
  const [caseReference, setCaseReference] = useState("");
  const [investigationPurpose, setInvestigationPurpose] = useState("");
  const [caseDescription, setCaseDescription] = useState("");
  const [status, setStatus] = useState("ACTIVE");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setError("");
    if (mode === "edit" && initialData) {
      setCaseTitle(initialData.case_title || "");
      setCaseReference(initialData.case_reference || "");
      setInvestigationPurpose(initialData.investigation_purpose || "");
      setCaseDescription(initialData.case_description || "");
      setStatus(initialData.status || "ACTIVE");
    } else {
      setCaseTitle("");
      setCaseReference("");
      setInvestigationPurpose("");
      setCaseDescription("");
      setStatus("ACTIVE");
    }
  }, [open, mode, initialData]);

  if (!open) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    if (caseTitle.trim().length < 3) {
      setError("Investigation title must be at least 3 characters.");
      return;
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/.test(caseReference.trim())) {
      setError("Case reference must be 3-64 alphanumeric, hyphen, or underscore characters.");
      return;
    }
    if (investigationPurpose.trim().length < 10) {
      setError("Please specify a legitimate authorized-use purpose (at least 10 characters).");
      return;
    }
    if (caseDescription.trim().length < 10) {
      setError("Case description must be at least 10 characters.");
      return;
    }

    setSubmitting(true);
    try {
      await onSubmit({
        case_title: caseTitle.trim(),
        case_reference: caseReference.trim().toUpperCase(),
        investigation_purpose: investigationPurpose.trim(),
        case_description: caseDescription.trim(),
        status,
      });
      onClose();
    } catch (err) {
      setError(err.message || "Unable to save investigation.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="investigation-modal-title"
    >
      <div
        className="fixed inset-0 bg-[#08070C]/80 backdrop-blur-sm"
        onClick={onClose}
      />

      <div className="ts-glass-card relative z-10 max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] pb-4">
          <div>
            <span className="rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 px-2.5 py-0.5 text-[11px] font-medium text-[#C4B5FD]">
              {mode === "edit" ? "Update Case" : "New Case"}
            </span>
            <h2
              id="investigation-modal-title"
              className="mt-2 text-lg font-bold text-[#F5F3F7]"
            >
              {mode === "edit" ? "Edit Investigation Details" : "Create New Investigation"}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close investigation modal"
            className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-3.5 py-3 text-xs text-[#F5F3F7]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-[#96919F]">
                Investigation Title *
              </span>
              <input
                type="text"
                required
                value={caseTitle}
                onChange={(e) => setCaseTitle(e.target.value)}
                placeholder="e.g. Brand Lookalike Domain Review"
                className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-[#96919F]">
                Case Reference *
              </span>
              <input
                type="text"
                required
                value={caseReference}
                onChange={(e) => setCaseReference(e.target.value)}
                placeholder="e.g. CASE-2026-001"
                className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 font-mono text-sm uppercase text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
            </label>
          </div>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#96919F]">
              Authorized-Use Purpose *
            </span>
            <input
              type="text"
              required
              value={investigationPurpose}
              onChange={(e) => setInvestigationPurpose(e.target.value)}
              placeholder="e.g. Authorized phishing infrastructure triage for security ops"
              className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
            />
          </label>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#96919F]">
              Case Description *
            </span>
            <textarea
              required
              rows={4}
              value={caseDescription}
              onChange={(e) => setCaseDescription(e.target.value)}
              placeholder="Summarize investigation scope, boundaries, and initial context..."
              className="w-full rounded-xl border border-[#303039] bg-[#08070C]/80 p-3 text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
            />
          </label>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#96919F]">Status</span>
            <select
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-sm text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
            >
              {STATUS_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>

          <div className="flex flex-wrap justify-end gap-2.5 border-t border-[#303039] pt-4">
            <button
              type="button"
              onClick={onClose}
              className="min-h-[40px] rounded-xl border border-[#303039] bg-[#241D2B] px-4 py-2 text-sm font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/50 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="ts-btn-primary inline-flex min-h-[40px] items-center gap-2 rounded-xl px-5 py-2 text-sm font-semibold text-[#F5F3F7] disabled:opacity-60 cursor-pointer"
            >
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              <span>{mode === "edit" ? "Save Changes" : "Create Investigation"}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
