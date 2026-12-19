import { ShieldCheck, GitCompare, AlertTriangle } from "lucide-react";

const TRUST_CONFIG = {
  verified: {
    label: "Verified",
    classes: "border-[#22C55E]/40 bg-[#22C55E]/12 text-[#22C55E]",
    dotClass: "bg-[#22C55E]",
    Icon: ShieldCheck,
  },
  matching: {
    label: "Matching Indicator",
    classes: "border-[#8B5CF6]/45 bg-[#8B5CF6]/15 text-[#C4B5FD]",
    dotClass: "bg-[#8B5CF6]",
    Icon: GitCompare,
  },
  unverified: {
    label: "Unverified Lead",
    classes: "border-[#F5B942]/40 bg-[#F59E0B]/12 text-[#F5B942]",
    dotClass: "bg-[#F5B942]",
    Icon: AlertTriangle,
  },
};

export function TrustBadge({ level = "unverified", showIcon = true }) {
  const key = (level || "unverified").toLowerCase();
  const resolved =
    key === "verified"
      ? TRUST_CONFIG.verified
      : key.includes("matching")
      ? TRUST_CONFIG.matching
      : TRUST_CONFIG.unverified;

  const { label, classes, dotClass, Icon } = resolved;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium whitespace-nowrap ${classes}`}
    >
      {showIcon ? (
        <Icon className="h-3.5 w-3.5 shrink-0" />
      ) : (
        <span className={`h-2 w-2 rounded-full ${dotClass}`} />
      )}
      <span>{label}</span>
    </span>
  );
}
