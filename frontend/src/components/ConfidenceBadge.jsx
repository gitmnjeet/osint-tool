import {
  CheckCircle2,
  GitCompare,
  AlertTriangle,
  HelpCircle,
  ShieldCheck,
} from "lucide-react";

const CONFIDENCE_CFG = {
  VERIFIED: {
    label: "VERIFIED",
    classes: "border-[#22C55E]/45 bg-[#22C55E]/15 text-[#22C55E]",
    Icon: ShieldCheck,
  },
  MATCHING_INDICATOR: {
    label: "MATCHING INDICATOR",
    classes: "border-[#8B5CF6]/50 bg-[#8B5CF6]/15 text-[#C4B5FD]",
    Icon: GitCompare,
  },
  UNVERIFIED_LEAD: {
    label: "UNVERIFIED LEAD",
    classes: "border-[#F5B942]/45 bg-[#F59E0B]/15 text-[#F5B942]",
    Icon: AlertTriangle,
  },
  HIGH: {
    label: "HIGH SUPPORT",
    classes: "border-[#22C55E]/40 bg-[#22C55E]/15 text-[#22C55E]",
    Icon: CheckCircle2,
  },
  MEDIUM: {
    label: "MEDIUM SUPPORT",
    classes: "border-[#8B5CF6]/45 bg-[#8B5CF6]/15 text-[#C4B5FD]",
    Icon: GitCompare,
  },
  LOW: {
    label: "LOW SUPPORT",
    classes: "border-[#F5B942]/45 bg-[#F59E0B]/15 text-[#F5B942]",
    Icon: AlertTriangle,
  },
  INSUFFICIENT_DATA: {
    label: "INSUFFICIENT DATA",
    classes: "border-[#303039] bg-[#241D2B] text-[#96919F]",
    Icon: HelpCircle,
  },
};

export function ConfidenceBadge({ confidence = "UNVERIFIED_LEAD" }) {
  const key = (confidence || "UNVERIFIED_LEAD").toUpperCase();
  const cfg = CONFIDENCE_CFG[key] || CONFIDENCE_CFG.UNVERIFIED_LEAD;
  const { label, classes, Icon } = cfg;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold whitespace-nowrap ${classes}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{label}</span>
    </span>
  );
}
