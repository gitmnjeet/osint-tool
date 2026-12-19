import { AlertTriangle, Info } from "lucide-react";
import { NODE_TYPE_META } from "./graphConstants";

export function GraphLegend() {
  return (
    <div className="ts-glass-card rounded-2xl p-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="space-y-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#96919F]">
            <Info className="h-3.5 w-3.5 text-[#A855F7]" />
            <span>Graph Node & Edge Legend</span>
          </div>

          <div className="flex flex-wrap gap-2">
            {Object.entries(NODE_TYPE_META).map(([key, meta]) => {
              const { Icon } = meta;
              return (
                <span
                  key={key}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${meta.badgeClass}`}
                >
                  <Icon className="h-3 w-3 shrink-0" />
                  <span>{meta.label}</span>
                </span>
              );
            })}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 border-t border-[#303039] pt-3 text-xs lg:border-t-0 lg:pt-0">
          <span className="inline-flex items-center gap-1.5 text-[#22C55E]">
            <span className="h-2.5 w-5 rounded-full bg-[#22C55E]" />
            HIGH Support
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#C4B5FD]">
            <span className="h-2.5 w-5 rounded-full bg-[#A855F7]" />
            MEDIUM Support
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#F5B942]">
            <span className="h-2.5 w-5 rounded-full bg-[#F5B942]" />
            LOW Support
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#F5B942]">
            <AlertTriangle className="h-3.5 w-3.5" />
            Dashed = Warning / Dismissed
          </span>
        </div>
      </div>
    </div>
  );
}
