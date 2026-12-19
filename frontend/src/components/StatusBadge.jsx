import { CheckCircle2, AlertCircle, Loader2 } from "lucide-react";

const STATUS_STYLES = {
  active: "border-[#8B5CF6]/40 bg-[#8B5CF6]/15 text-[#F5F3F7]",
  "in review": "border-[#EC4899]/40 bg-[#EC4899]/15 text-[#F5F3F7]",
  completed: "border-[#22C55E]/40 bg-[#22C55E]/15 text-[#22C55E]",
  draft: "border-[#F5B942]/40 bg-[#F5B942]/15 text-[#F5B942]",
  archived: "border-[#303039] bg-[#241D2B]/70 text-[#96919F]",
  pending: "border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#F59E0B]",
};

const DISPLAY_LABELS = {
  active: "Active",
  "in review": "In Review",
  completed: "Completed",
  draft: "Draft",
  archived: "Archived",
  pending: "Pending",
};

export function StatusBadge({ status, label, state, detail }) {
  if (label !== undefined && state !== undefined) {
    const healthStyles = {
      ok: "border-[#22C55E]/35 bg-[#22C55E]/10 text-[#22C55E]",
      error: "border-[#EC4899]/40 bg-[#EC4899]/10 text-[#EC4899]",
      loading: "border-[#303039] bg-[#241D2B]/70 text-[#96919F]",
    };

    const Icon =
      state === "ok" ? CheckCircle2 : state === "error" ? AlertCircle : Loader2;

    return (
      <div
        className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-3 text-sm ${
          healthStyles[state] || healthStyles.loading
        }`}
      >
        <div className="flex items-center gap-2.5 font-medium">
          <Icon className={`h-4 w-4 shrink-0 ${state === "loading" ? "animate-spin" : ""}`} />
          <span>{label}</span>
        </div>
        <span className="font-mono text-xs opacity-90 truncate">{detail}</span>
      </div>
    );
  }

  const normalized = (status || "pending").replace(/_/g, " ").toLowerCase();
  const badgeStyle = STATUS_STYLES[normalized] || STATUS_STYLES.pending;
  const displayText = DISPLAY_LABELS[normalized] || status;
  const dotColor =
    normalized === "completed"
      ? "bg-[#22C55E]"
      : normalized === "active"
      ? "bg-[#8B5CF6]"
      : normalized === "in review"
      ? "bg-[#EC4899]"
      : normalized === "draft"
      ? "bg-[#F5B942]"
      : "bg-[#96919F]";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium whitespace-nowrap ${badgeStyle}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotColor}`} />
      <span>{displayText}</span>
    </span>
  );
}
