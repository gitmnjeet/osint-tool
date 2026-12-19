import { memo } from "react";
import { Handle, Position } from "@xyflow/react";
import { AlertTriangle, FileText } from "lucide-react";
import { NODE_TYPE_META } from "./graphConstants";

function IndicatorNodeComponent({ data, selected }) {
  const meta = NODE_TYPE_META[data.nodeType] || NODE_TYPE_META.EVIDENCE_RECORD;
  const { Icon } = meta;
  const hasWarnings = data.showWarnings && (data.warningCount || 0) > 0;

  return (
    <div
      className={`group relative w-[238px] rounded-2xl border bg-[#17151B]/95 px-3.5 py-3 shadow-xl backdrop-blur-md transition-all ${
        selected
          ? "border-[#EC4899] ring-2 ring-[#8B5CF6]/55 shadow-[0_0_28px_-4px_rgba(139,92,246,0.7)]"
          : `${meta.borderClass} hover:border-[#A855F7]`
      }`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border-2 !border-[#08070C] !bg-[#8B5CF6]"
      />
      <Handle
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border-2 !border-[#08070C] !bg-[#D946EF]"
      />

      {/* Top row: node type pill + warning indicator */}
      <div className="flex items-center justify-between gap-2">
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${meta.badgeClass}`}
        >
          <Icon className="h-3 w-3 shrink-0" />
          <span>{meta.label}</span>
        </span>

        {hasWarnings && (
          <span
            title={`${data.warningCount} false-link or quality warning(s)`}
            className="inline-flex items-center gap-1 rounded-full border border-[#F5B942]/50 bg-[#F59E0B]/15 px-1.5 py-0.5 text-[10px] font-semibold text-[#F5B942]"
          >
            <AlertTriangle className="h-3 w-3 shrink-0" />
            <span>{data.warningCount}</span>
          </span>
        )}
      </div>

      {/* Main indicator value */}
      <div
        title={data.indicatorValue}
        className="mt-2 truncate font-mono text-xs font-semibold text-[#F5F3F7]"
      >
        {data.indicatorValue}
      </div>

      {/* Footer metadata: confidence + evidence count */}
      <div className="mt-2.5 flex items-center justify-between gap-2 border-t border-[#303039]/80 pt-2 text-[10px]">
        <span className="inline-flex items-center gap-1 font-medium text-[#96919F]">
          <FileText className="h-3 w-3 text-[#A855F7]" />
          <span>{data.evidenceCount} evidence</span>
        </span>

        {data.confidence ? (
          <span
            className={`rounded-full px-2 py-0.5 font-semibold uppercase ${
              data.confidence === "HIGH"
                ? "bg-[#22C55E]/15 text-[#22C55E]"
                : data.confidence === "MEDIUM"
                  ? "bg-[#8B5CF6]/20 text-[#C4B5FD]"
                  : "bg-[#F59E0B]/15 text-[#F5B942]"
            }`}
          >
            {data.confidence}
          </span>
        ) : (
          <span className="rounded-full bg-[#241D2B] px-2 py-0.5 font-medium text-[#96919F]">
            UNLINKED
          </span>
        )}
      </div>
    </div>
  );
}

export const IndicatorNode = memo(IndicatorNodeComponent);
