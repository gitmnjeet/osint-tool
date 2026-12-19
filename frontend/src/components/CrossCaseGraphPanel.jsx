import { useMemo } from "react";
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  Controls,
  MiniMap,
  Handle,
  Position,
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  MarkerType,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { FolderSearch, AlertTriangle, Layers } from "lucide-react";

function CaseNode({ data }) {
  return (
    <div className="min-w-[190px] max-w-[230px] rounded-xl border border-[#8B5CF6]/55 bg-[#17151B]/95 px-3.5 py-2.5 shadow-lg">
      <Handle type="source" position={Position.Right} className="!bg-[#8B5CF6]" />
      <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#C4B5FD]">
        <FolderSearch className="h-3.5 w-3.5 text-[#A855F7]" />
        <span>Authorized Case</span>
      </div>
      <div className="mt-1 font-mono text-xs font-bold text-[#F5F3F7] truncate">
        {data.label}
      </div>
      <div className="text-[11px] text-[#96919F] truncate">{data.subtitle}</div>
    </div>
  );
}

function SharedIndicatorNode({ data }) {
  const conf = (data.confidenceLabel || "UNVERIFIED_LEAD").toUpperCase();
  const badgeStyle =
    conf === "VERIFIED"
      ? "border-[#22C55E]/50 bg-[#22C55E]/15 text-[#22C55E]"
      : conf === "MATCHING_INDICATOR"
        ? "border-[#8B5CF6]/55 bg-[#8B5CF6]/20 text-[#C4B5FD]"
        : "border-[#F5B942]/45 bg-[#F59E0B]/15 text-[#F5B942]";

  return (
    <div className="min-w-[210px] max-w-[260px] rounded-xl border border-[#D946EF]/45 bg-[#241D2B]/95 px-3.5 py-2.5 shadow-lg">
      <Handle type="target" position={Position.Left} className="!bg-[#D946EF]" />
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold text-[#D946EF]">
          <Layers className="h-3 w-3" />
          {data.indicatorType}
        </span>
        {data.warningCount > 0 && (
          <span
            className="inline-flex items-center gap-0.5 text-[10px] font-semibold text-[#F5B942]"
            title="Shared infrastructure / review warnings present"
          >
            <AlertTriangle className="h-3 w-3" />
            {data.warningCount}
          </span>
        )}
      </div>
      <div className="mt-1 font-mono text-xs font-bold text-[#F5F3F7] truncate">
        {data.label}
      </div>
      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-1.5">
        <span className={`rounded-full border px-2 py-0.5 text-[9px] font-bold ${badgeStyle}`}>
          {conf.replace("_", " ")}
        </span>
        <span className="text-[10px] text-[#96919F]">
          {data.investigationCount} cases • {data.supportingEvidenceCount} ev
        </span>
      </div>
    </div>
  );
}

function CrossCaseEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  markerEnd,
}) {
  const [edgePath, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });

  const isDerived = data?.linkKind === "EXTRACTED_TELEMETRY";
  const stroke =
    data?.confidenceLabel === "MATCHING_INDICATOR"
      ? "#A855F7"
      : data?.confidenceLabel === "VERIFIED"
        ? "#22C55E"
        : "#F5B942";

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke,
          strokeWidth: 2,
          strokeDasharray: isDerived || data?.hasWarning ? "6 4" : undefined,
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
            onClick={() => data?.onSelectIndicator?.(data.indicatorType, data.normalizedValue)}
            className="inline-flex items-center gap-1 rounded-full border border-[#303039] bg-[#17151B]/95 px-2 py-0.5 text-[10px] font-medium text-[#F5F3F7] hover:border-[#8B5CF6] cursor-pointer"
          >
            <span>{data?.linkLabel}</span>
            {data?.hasWarning && <AlertTriangle className="h-2.5 w-2.5 text-[#F5B942]" />}
          </button>
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

const NODE_TYPES = {
  caseNode: CaseNode,
  sharedIndicatorNode: SharedIndicatorNode,
};

const EDGE_TYPES = {
  crossCaseEdge: CrossCaseEdge,
};

function CrossCaseGraphInner({ graphData, onSelectIndicator, onSelectInvestigation }) {
  const { rfNodes, rfEdges } = useMemo(() => {
    const rawNodes = graphData?.nodes || [];
    const rawEdges = graphData?.edges || [];

    const mappedNodes = rawNodes.map((n) => ({
      id: n.id,
      type: n.node_kind === "INVESTIGATION" ? "caseNode" : "sharedIndicatorNode",
      position: { x: n.position_x, y: n.position_y },
      data: {
        label: n.label,
        subtitle: n.subtitle,
        nodeKind: n.node_kind,
        investigationId: n.investigation_id,
        indicatorType: n.indicator_type,
        normalizedValue: n.normalized_value,
        confidenceLabel: n.confidence_label,
        warningCount: n.warning_count,
        investigationCount: n.investigation_count,
        supportingEvidenceCount: n.supporting_evidence_count,
      },
    }));

    const mappedEdges = rawEdges.map((e) => ({
      id: e.id,
      type: "crossCaseEdge",
      source: e.source,
      target: e.target,
      markerEnd: {
        type: MarkerType.ArrowClosed,
        width: 14,
        height: 14,
        color:
          e.confidence_label === "MATCHING_INDICATOR"
            ? "#A855F7"
            : e.confidence_label === "VERIFIED"
              ? "#22C55E"
              : "#F5B942",
      },
      data: {
        linkKind: e.link_kind,
        linkLabel: e.link_label,
        confidenceLabel: e.confidence_label,
        indicatorType: e.indicator_type,
        normalizedValue: e.normalized_value,
        hasWarning: e.has_warning,
        onSelectIndicator,
      },
    }));

    return { rfNodes: mappedNodes, rfEdges: mappedEdges };
  }, [graphData, onSelectIndicator]);

  return (
    <div className="h-[440px] w-full rounded-xl border border-[#303039] bg-[#08070C] overflow-hidden">
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        nodeTypes={NODE_TYPES}
        edgeTypes={EDGE_TYPES}
        onNodeClick={(_, node) => {
          if (node.data?.nodeKind === "INDICATOR") {
            onSelectIndicator?.(node.data.indicatorType, node.data.normalizedValue);
          } else if (node.data?.nodeKind === "INVESTIGATION") {
            onSelectInvestigation?.(node.data.investigationId);
          }
        }}
        forceColorMode="dark"
        fitView
        fitViewOptions={{ padding: 0.2 }}
        minZoom={0.25}
        maxZoom={1.8}
      >
        <Background gap={24} size={1} color="#303039" />
        <Controls
          showInteractive={false}
          className="!border-[#303039] !bg-[#17151B] !text-[#F5F3F7]"
        />
        <MiniMap
          pannable
          zoomable
          nodeColor={(n) =>
            n.data?.nodeKind === "INVESTIGATION" ? "#8B5CF6" : "#D946EF"
          }
          maskColor="rgba(8, 7, 12, 0.72)"
          className="!border !border-[#303039] !bg-[#17151B]"
        />
      </ReactFlow>
    </div>
  );
}

export function CrossCaseGraphPanel(props) {
  return (
    <ReactFlowProvider>
      <CrossCaseGraphInner {...props} />
    </ReactFlowProvider>
  );
}
