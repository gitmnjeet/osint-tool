import { ShieldCheck, ShieldAlert, Link2Off, AlertTriangle } from "lucide-react";

const STATUS_MAP = {
  INTACT: {
    label: "INTACT",
    classes: "border-[#22C55E]/40 bg-[#22C55E]/15 text-[#22C55E]",
    Icon: ShieldCheck,
  },
  TAMPER_DETECTED: {
    label: "TAMPER DETECTED",
    classes: "border-[#EC4899]/45 bg-[#EC4899]/15 text-[#EC4899]",
    Icon: ShieldAlert,
  },
  CHAIN_BROKEN: {
    label: "CHAIN BROKEN",
    classes: "border-[#F59E0B]/45 bg-[#F59E0B]/15 text-[#F5B942]",
    Icon: Link2Off,
  },
  VERIFICATION_ERROR: {
    label: "VERIFICATION ERROR",
    classes: "border-[#F5B942]/45 bg-[#F59E0B]/15 text-[#F5B942]",
    Icon: AlertTriangle,
  },
};

export function IntegrityBadge({ status = "INTACT" }) {
  const key = (status || "INTACT").toUpperCase();
  const cfg = STATUS_MAP[key] || STATUS_MAP.VERIFICATION_ERROR;
  const { label, classes, Icon } = cfg;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold whitespace-nowrap ${classes}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{label}</span>
    </span>
  );
}
