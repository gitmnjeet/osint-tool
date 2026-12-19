import { TrustBadge } from "./TrustBadge";

const LEGEND_ITEMS = [
  {
    level: "verified",
    description: "Confirmed via consistent primary source evidence.",
  },
  {
    level: "matching",
    description: "Correlated across multiple identifiers awaiting corroboration.",
  },
  {
    level: "unverified",
    description: "Initial signal requiring analyst verification.",
  },
];

export function TrustLegend({ compact = false }) {
  return (
    <div className="ts-glass-card rounded-2xl p-4 sm:p-5">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <h3 className="text-sm font-semibold text-[#F5F3F7]">
          Evidence Trust Legend
        </h3>
        <span className="text-[11px] font-medium text-[#96919F]">
          Classification Guide
        </span>
      </div>

      <div
        className={
          compact
            ? "flex flex-wrap gap-3"
            : "grid grid-cols-1 md:grid-cols-3 gap-3"
        }
      >
        {LEGEND_ITEMS.map((item) => (
          <div
            key={item.level}
            className="flex flex-col gap-2 rounded-xl border border-[#303039] bg-[#241D2B]/45 p-3"
          >
            <div>
              <TrustBadge level={item.level} />
            </div>
            {!compact && (
              <p className="text-xs leading-relaxed text-[#96919F]">
                {item.description}
              </p>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
