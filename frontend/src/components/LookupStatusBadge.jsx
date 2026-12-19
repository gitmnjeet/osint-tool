import {
  CheckCircle2,
  MinusCircle,
  AlertTriangle,
  AlertCircle,
  Clock,
  FileWarning,
  FileCode2,
} from "lucide-react";

const STATUS_STYLES = {
  SUCCESS: {
    label: "SUCCESS",
    classes: "border-[#22C55E]/40 bg-[#22C55E]/15 text-[#22C55E]",
    Icon: CheckCircle2,
  },
  NO_MATCH: {
    label: "NO MATCH",
    classes: "border-[#8B5CF6]/45 bg-[#8B5CF6]/15 text-[#C4B5FD]",
    Icon: MinusCircle,
  },
  RATE_LIMITED: {
    label: "RATE LIMITED",
    classes: "border-[#F59E0B]/45 bg-[#F59E0B]/15 text-[#F5B942]",
    Icon: Clock,
  },
  TIMEOUT: {
    label: "TIMEOUT",
    classes: "border-[#F59E0B]/45 bg-[#F59E0B]/15 text-[#F5B942]",
    Icon: Clock,
  },
  UNAVAILABLE: {
    label: "UNAVAILABLE",
    classes: "border-[#303039] bg-[#241D2B] text-[#96919F]",
    Icon: AlertTriangle,
  },
  INVALID_RESPONSE: {
    label: "INVALID RESPONSE",
    classes: "border-[#EC4899]/45 bg-[#EC4899]/15 text-[#EC4899]",
    Icon: FileWarning,
  },
  ERROR: {
    label: "ERROR",
    classes: "border-[#EC4899]/45 bg-[#EC4899]/15 text-[#EC4899]",
    Icon: AlertCircle,
  },
  STATIC_ARTIFACT: {
    label: "STATIC ARTIFACT",
    classes: "border-[#A855F7]/40 bg-[#A855F7]/15 text-[#C4B5FD]",
    Icon: FileCode2,
  },
};

export function LookupStatusBadge({ status = "SUCCESS", recordCategory = "" }) {
  const key = (status || "SUCCESS").toUpperCase();
  const cfg = STATUS_STYLES[key] || STATUS_STYLES.ERROR;
  const { label, classes, Icon } = cfg;
  const isFailed = recordCategory === "FAILED_LOOKUP";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold whitespace-nowrap ${classes}`}
      title={isFailed ? "Failed lookup telemetry (non-corroborative)" : label}
    >
      <Icon className="h-3 w-3 shrink-0" />
      <span>{label}</span>
    </span>
  );
}
