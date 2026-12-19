import { memo } from "react";
import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  getSmoothStepPath,
} from "@xyflow/react";
import { AlertTriangle } from "lucide-react";
import { CONFIDENCE_COLORS } from "./graphConstants";

const LABEL_BADGE_MAP = {
  VERIFIED: {
    text: "VERIFIED",
    classes: "bg-[#22C55E]/20 text-[#22C55E]",
    stroke: "#22C55E",
  },
  MATCHING_INDICATOR: {
    text: "MATCHING INDICATOR",
    classes: "bg-[#8B5CF6]/25 text-[#C4B5FD]",
    stroke: "#A855F7",
  },
  UNVERIFIED_LEAD: {
    text: "UNVERIFIED LEAD",
    classes: "bg-[#F59E0B]/20 text-[#F5B942]",
    stroke: "#F5B942",
  },
};

function CorrelationEdgeComponent({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  selected,
  markerEnd,
}) {
  const parallelCount = Number(data?.parallelCount || 1);
  const parallelIndex = Number(data?.parallelIndex || 0);
  const centeredOffset = parallelIndex - (parallelCount - 1) / 2;

  const [edgePath, baseLabelX, baseLabelY] =
    parallelCount > 1
      ? getBezierPath({
          sourceX,
          sourceY,
          sourcePosition,
          targetX,
          targetY,
          targetPosition,
          curvature: 0.25 + centeredOffset * 0.22,
        })
      : getSmoothStepPath({
          sourceX,
          sourceY,
          targetX,
          targetY,
          sourcePosition,
          targetPosition,
          borderRadius: 16,
        });

  const labelX = baseLabelX + centeredOffset * 18;
  const labelY = baseLabelY + centeredOffset * 38;

  const confidence = (data?.confidence || "LOW").toUpperCase();
  const effectiveLabel = (data?.effectiveConfidenceLabel || "").toUpperCase();
  const badgeCfg = LABEL_BADGE_MAP[effectiveLabel] || null;
  const showWarning = Boolean(data?.showWarnings && data?.hasWarning);
  const strokeColor = selected
    ? "#EC4899"
    : badgeCfg?.stroke || CONFIDENCE_COLORS[confidence] || "#96919F";

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke: strokeColor,
          strokeWidth: selected ? 3 : 2,
          strokeDasharray:
            showWarning || data?.reviewStatus === "DISMISSED_FALSE_LINK"
              ? "6 4"
              : undefined,
          opacity: data?.reviewStatus === "DISMISSED_FALSE_LINK" ? 0.55 : 0.92,
        }}
      />
      <EdgeLabelRenderer>
        <div
          style={{
            position: "absolute",
            transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
            pointerEvents: "all",
          }}
          className="nodrag nopan"
        >
          <button
            type="button"
            onClick={(event) => {
              event.stopPropagation();
              data?.onSelectEdge?.(data);
            }}
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-semibold shadow-lg backdrop-blur-md transition-all cursor-pointer ${
              selected
                ? "border-[#EC4899] bg-[#241D2B] text-[#F5F3F7] ring-2 ring-[#EC4899]/40"
                : "border-[#303039] bg-[#17151B]/95 text-[#F5F3F7] hover:border-[#8B5CF6]"
            }`}
          >
            <span>{data?.edgeLabel || "Relationship"}</span>
            <span
              className={`rounded px-1.5 py-0.5 text-[9px] font-bold ${
                badgeCfg
                  ? badgeCfg.classes
                  : confidence === "HIGH"
                    ? "bg-[#22C55E]/20 text-[#22C55E]"
                    : confidence === "MEDIUM"
                      ? "bg-[#8B5CF6]/25 text-[#C4B5FD]"
                      : "bg-[#F59E0B]/20 text-[#F5B942]"
              }`}
            >
              {badgeCfg ? badgeCfg.text : confidence}
            </span>
            {data?.reviewStatus === "DISMISSED_FALSE_LINK" && (
              <span className="rounded bg-[#EC4899]/20 px-1 py-0.5 text-[9px] font-bold text-[#EC4899]">
                REJECTED
              </span>
            )}
            <span className="text-[#96919F]">
              {data?.supportingEvidenceCount || 0} ev
            </span>
            {showWarning && (
              <AlertTriangle
                aria-label="False-link warning"
                className="h-3 w-3 shrink-0 text-[#F5B942]"
              />
            )}
          </button>
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

export const CorrelationEdge = memo(CorrelationEdgeComponent);
