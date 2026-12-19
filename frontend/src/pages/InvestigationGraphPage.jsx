import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  Controls,
  MiniMap,
  MarkerType,
  useNodesState,
  useEdgesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Share2,
  ZoomIn,
  ZoomOut,
  Maximize2,
  RotateCcw,
  SlidersHorizontal,
  AlertTriangle,
  GitCompare,
  Play,
  RefreshCw,
  ShieldAlert,
  CheckCircle2,
  AlertCircle,
  Loader2,
  ChevronLeft,
  ChevronRight,
  Download,
} from "lucide-react";

import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";
import { getEvidenceDetail } from "../services/evidenceService";
import {
  getCorrelationDetail,
  reviewCorrelationRelationship,
  runInvestigationCorrelation,
} from "../services/correlationService";
import {
  downloadInvestigationGraphML,
  getInvestigationGraph,
} from "../services/graphService";
import { IndicatorNode } from "../components/graph/IndicatorNode";
import { CorrelationEdge } from "../components/graph/CorrelationEdge";
import { GraphFilterSidebar } from "../components/graph/GraphFilterSidebar";
import { GraphLegend } from "../components/graph/GraphLegend";
import { GraphDetailDrawer } from "../components/graph/GraphDetailDrawer";
import { NODE_TYPE_META } from "../components/graph/graphConstants";

const DEFAULT_FILTERS = {
  search: "",
  confidence: "ALL",
  edgeType: "ALL",
  indicatorType: "ALL",
  reviewStatus: "ALL",
  warningSeverity: "ALL",
};

const NODE_TYPES = {
  indicatorNode: IndicatorNode,
};

const EDGE_TYPES = {
  correlationEdge: CorrelationEdge,
};

function InvestigationGraphWorkspaceInner() {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "";
  const { zoomIn, zoomOut, fitView } = useReactFlow();

  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState(initialCaseId);
  const [bootLoading, setBootLoading] = useState(true);

  const [filters, setFilters] = useState(DEFAULT_FILTERS);
  const [showWarnings, setShowWarnings] = useState(true);
  const [filtersOpen, setFiltersOpen] = useState(true);
  const [page, setPage] = useState(1);

  const [graphPayload, setGraphPayload] = useState(null);
  const [loading, setLoading] = useState(false);
  const [runningCorrelation, setRunningCorrelation] = useState(false);
  const [exportingGraphML, setExportingGraphML] = useState(false);
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");

  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const initialPositionsRef = useRef(new Map());

  const [selection, setSelection] = useState({ type: null, id: null });
  const [nodeEvidenceDetails, setNodeEvidenceDetails] = useState([]);
  const [nodeEvidenceLoading, setNodeEvidenceLoading] = useState(false);
  const [edgeDetail, setEdgeDetail] = useState(null);
  const [edgeLoading, setEdgeLoading] = useState(false);

  const selectedInvestigation = investigations.find(
    (inv) => String(inv.id) === String(selectedInvestigationId)
  );
  const myMembership = selectedInvestigation?.members?.find(
    (m) => m.user_id === user?.id
  );
  const canEditCase =
    Boolean(selectedInvestigation) &&
    user?.role !== "VIEWER" &&
    (user?.role === "ADMIN" ||
      selectedInvestigation?.created_by === user?.id ||
      myMembership?.permission === "OWNER" ||
      myMembership?.permission === "EDITOR");

  // Load authorized investigations list
  useEffect(() => {
    let cancelled = false;
    const loadCases = async () => {
      setBootLoading(true);
      try {
        const res = await listInvestigations({ includeArchived: true });
        if (!cancelled) {
          const items = res.items || [];
          setInvestigations(items);
          if (!initialCaseId && items.length > 0) {
            setSelectedInvestigationId(String(items[0].id));
          }
        }
      } catch (err) {
        if (!cancelled) setError(err?.message || "Failed to load investigations.");
      } finally {
        if (!cancelled) setBootLoading(false);
      }
    };
    loadCases();
    return () => {
      cancelled = true;
    };
  }, [initialCaseId]);

  const handleOpenEdge = useCallback(
    async (edgeMeta) => {
      if (!selectedInvestigationId || !edgeMeta?.correlationId) return;
      setSelection({ type: "edge", id: edgeMeta.id || `corr-${edgeMeta.correlationId}` });
      setEdgeLoading(true);
      try {
        const detail = await getCorrelationDetail(
          selectedInvestigationId,
          edgeMeta.correlationId
        );
        setEdgeDetail(detail);
      } catch (err) {
        setError(err?.message || "Failed to load correlation details.");
      } finally {
        setEdgeLoading(false);
      }
    },
    [selectedInvestigationId]
  );

  const handleSelectNode = useCallback(
    async (rfNode) => {
      if (!selectedInvestigationId || !rfNode) return;
      setSelection({ type: "node", id: rfNode.id });
      setEdgeDetail(null);

      const evIds = (rfNode.data?.evidenceIds || []).slice(0, 6);
      if (evIds.length === 0) {
        setNodeEvidenceDetails([]);
        return;
      }

      setNodeEvidenceLoading(true);
      try {
        const results = await Promise.all(
          evIds.map((eid) => getEvidenceDetail(selectedInvestigationId, eid))
        );
        setNodeEvidenceDetails(results);
      } catch (err) {
        setError(err?.message || "Failed to load node evidence details.");
        setNodeEvidenceDetails([]);
      } finally {
        setNodeEvidenceLoading(false);
      }
    },
    [selectedInvestigationId]
  );

  // Fetch graph data from backend whenever case or filters change
  const loadGraph = useCallback(async () => {
    if (!selectedInvestigationId) {
      setGraphPayload(null);
      setNodes([]);
      setEdges([]);
      return;
    }

    setLoading(true);
    setError("");
    try {
      const data = await getInvestigationGraph(selectedInvestigationId, {
        ...filters,
        includeWarnings: true,
        page,
        pageSize: 150,
      });
      setGraphPayload(data);

      const nextPosMap = new Map();
      const rfNodes = (data.nodes || []).map((n) => {
        const pos = { x: n.position?.x ?? 0, y: n.position?.y ?? 0 };
        nextPosMap.set(n.id, pos);
        return {
          id: n.id,
          type: "indicatorNode",
          position: pos,
          data: {
            id: n.id,
            nodeType: n.node_type,
            indicatorValue: n.indicator_value,
            normalizedValue: n.normalized_value,
            confidence: n.confidence,
            evidenceCount: n.evidence_count,
            evidenceIds: n.evidence_ids,
            primaryEvidenceId: n.primary_evidence_id,
            sourceNames: n.source_names,
            warningCount: n.warning_count,
            maxWarningSeverity: n.max_warning_severity,
            warningTypes: n.warning_types,
            relatedNodeIds: n.related_node_ids,
            showWarnings: true,
          },
        };
      });
      initialPositionsRef.current = nextPosMap;

      const pairBuckets = new Map();
      for (const e of data.edges || []) {
        const pairKey = [e.source, e.target].sort().join("||");
        if (!pairBuckets.has(pairKey)) pairBuckets.set(pairKey, []);
        pairBuckets.get(pairKey).push(e.id);
      }

      const rfEdges = (data.edges || []).map((e) => {
        const pairKey = [e.source, e.target].sort().join("||");
        const bucket = pairBuckets.get(pairKey) || [e.id];
        const parallelIndex = Math.max(0, bucket.indexOf(e.id));
        const parallelCount = bucket.length;
        return {
          id: e.id,
          type: "correlationEdge",
          source: e.source,
          target: e.target,
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 16,
            height: 16,
            color:
              e.confidence === "HIGH"
                ? "#22C55E"
                : e.confidence === "MEDIUM"
                  ? "#A855F7"
                  : "#F5B942",
          },
          data: {
            id: e.id,
            correlationId: e.correlation_id,
            ruleId: e.rule_id,
            ruleName: e.rule_name,
            edgeType: e.edge_type,
            edgeLabel: e.edge_label,
            confidence: e.confidence,
            confidenceLabel: e.confidence_label,
            effectiveConfidenceLabel: e.effective_confidence_label,
            confidenceExplanation: e.confidence_explanation || [],
            sourceReliabilityCategory: e.source_reliability_category,
            freshnessStatus: e.freshness_status,
            corroborationCount: e.corroboration_count,
            conflictStatus: e.conflict_status,
            supportingEvidenceIds: e.supporting_evidence_ids,
            supportingEvidenceCount: e.supporting_evidence_count,
            reviewStatus: e.review_status,
            hasWarning: e.has_warning,
            warningCount: e.warning_count,
            maxWarningSeverity: e.max_warning_severity,
            parallelIndex,
            parallelCount,
            showWarnings: true,
            onSelectEdge: handleOpenEdge,
          },
        };
      });

      setNodes(rfNodes);
      setEdges(rfEdges);
    } catch (err) {
      setError(err?.message || "Failed to load investigation graph.");
    } finally {
      setLoading(false);
    }
  }, [selectedInvestigationId, filters, page, setNodes, setEdges, handleOpenEdge]);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  // Synchronize warning visibility toggle cleanly without discarding positions
  useEffect(() => {
    setNodes((prev) =>
      prev.map((n) => ({
        ...n,
        data: { ...n.data, showWarnings },
      }))
    );
    setEdges((prev) =>
      prev.map((e) => ({
        ...e,
        data: { ...e.data, showWarnings },
      }))
    );
  }, [showWarnings, setNodes, setEdges]);

  const nodesMap = useMemo(() => {
    const map = new Map();
    for (const n of nodes) map.set(n.id, n);
    return map;
  }, [nodes]);

  const selectedNodeObj =
    selection.type === "node" ? nodesMap.get(selection.id) || null : null;

  const handleInvestigationChange = (nextId) => {
    setSelectedInvestigationId(nextId);
    setSelection({ type: null, id: null });
    setEdgeDetail(null);
    setNodeEvidenceDetails([]);
    setPage(1);
    setFeedback("");
    if (nextId) {
      setSearchParams({ investigationId: nextId });
    } else {
      setSearchParams({});
    }
  };

  const handleFilterChange = (field, value) => {
    setPage(1);
    setFilters((prev) => ({ ...prev, [field]: value }));
  };

  const handleResetFilters = () => {
    setPage(1);
    setFilters(DEFAULT_FILTERS);
    setShowWarnings(true);
  };

  const handleResetLayout = () => {
    setNodes((prev) =>
      prev.map((n) => ({
        ...n,
        position: initialPositionsRef.current.get(n.id) || n.position,
      }))
    );
    setTimeout(() => fitView({ padding: 0.2, duration: 250 }), 40);
  };

  const handleRunCorrelation = async () => {
    if (!selectedInvestigationId || !canEditCase) return;
    setRunningCorrelation(true);
    setError("");
    setFeedback("");
    try {
      const res = await runInvestigationCorrelation(selectedInvestigationId);
      setFeedback(res.summary);
      await loadGraph();
      setTimeout(() => fitView({ padding: 0.2, duration: 250 }), 80);
    } catch (err) {
      setError(err?.message || "Could not run correlation engine.");
    } finally {
      setRunningCorrelation(false);
    }
  };

  const handleSelectNodeById = (nodeId) => {
    const target = nodesMap.get(nodeId);
    if (target) {
      handleSelectNode(target);
      fitView({ nodes: [{ id: nodeId }], padding: 0.5, duration: 300 });
    }
  };

  const handleSubmitReview = async (correlationId, reviewPayload) => {
    await reviewCorrelationRelationship(
      selectedInvestigationId,
      correlationId,
      reviewPayload
    );
    const updatedDetail = await getCorrelationDetail(
      selectedInvestigationId,
      correlationId
    );
    setEdgeDetail(updatedDetail);
    await loadGraph();
  };

  if (bootLoading) {
    return <LoadingState message="Loading investigation graph workspace..." />;
  }

  const summary = graphPayload?.summary || {
    total_nodes: 0,
    filtered_nodes: 0,
    total_edges: 0,
    filtered_edges: 0,
    warning_count: 0,
    missing_evidence_references: 0,
    confidence_counts: {},
  };

  const filtersApplied =
    filters.search.trim() !== "" ||
    filters.confidence !== "ALL" ||
    filters.edgeType !== "ALL" ||
    filters.indicatorType !== "ALL" ||
    filters.reviewStatus !== "ALL" ||
    filters.warningSeverity !== "ALL";

  return (
    <div className="space-y-5">
      <PageHeader
        title="Investigation Graph"
        subtitle="Interactive relationship map of validated indicators, evidence ledger records, correlations, and false-link warnings."
        badge="Explainable Graph"
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            <select
              aria-label="Select investigation"
              value={selectedInvestigationId}
              onChange={(e) => handleInvestigationChange(e.target.value)}
              className="min-h-[40px] min-w-[220px] rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
            >
              {investigations.length === 0 && (
                <option value="">No authorized cases</option>
              )}
              {investigations.map((inv) => (
                <option key={inv.id} value={String(inv.id)}>
                  {inv.case_reference} — {inv.case_title}
                </option>
              ))}
            </select>

            {canEditCase && (
              <button
                type="button"
                onClick={handleRunCorrelation}
                disabled={runningCorrelation || !selectedInvestigationId}
                className="ts-btn-primary inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-white disabled:opacity-60"
              >
                {runningCorrelation ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Play className="h-4 w-4" />
                )}
                <span>
                  {runningCorrelation ? "Correlating..." : "Run Correlation"}
                </span>
              </button>
            )}
          </div>
        }
      />

      {/* Analytical Safety Guardrail */}
      <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/30 bg-[#241D2B]/65 px-4 py-3 text-xs text-[#96919F]">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
        <p className="leading-relaxed">
          <strong className="text-[#F5F3F7]">Analytical Notice:</strong> Every edge on
          this canvas comes strictly from persisted Phase 7{" "}
          <code>CorrelationRelationship</code> records and traces back to Phase 6{" "}
          <code>EvidenceRecord</code> hashes. Technical overlaps highlight shared
          infrastructure only and do not establish common ownership or personal identity.
        </p>
      </div>

      {/* Feedback & Errors */}
      {error && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]">
          <AlertCircle className="h-4 w-4 shrink-0 text-[#EC4899]" />
          <span>{error}</span>
        </div>
      )}
      {feedback && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-[#22C55E]/40 bg-[#22C55E]/10 px-4 py-3 text-xs text-[#F5F3F7]">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-[#22C55E]" />
          <span>{feedback}</span>
        </div>
      )}
      {summary.missing_evidence_references > 0 && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-[#F5B942]/40 bg-[#F59E0B]/10 px-4 py-3 text-xs text-[#F5B942]">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>
            {summary.missing_evidence_references} stale or out-of-scope evidence
            reference(s) were omitted for cross-case integrity protection.
          </span>
        </div>
      )}

      {/* Graph Statistics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Graph Nodes"
          value={summary.filtered_nodes}
          caption={`${summary.total_nodes} total unique indicator/evidence nodes`}
          icon={Share2}
          accent="purple"
          isDemo={false}
        />
        <StatCard
          title="Relationships"
          value={summary.filtered_edges}
          caption={`${summary.total_edges} persisted correlation links`}
          icon={GitCompare}
          accent="magenta"
          isDemo={false}
        />
        <StatCard
          title="False-Link Warnings"
          value={summary.warning_count}
          caption="Flagged overlaps preserved for analyst review"
          icon={AlertTriangle}
          accent="pink"
          isDemo={false}
        />
        <StatCard
          title="High Support Links"
          value={summary.confidence_counts?.HIGH ?? 0}
          caption="Corroborated across multiple independent sources"
          icon={CheckCircle2}
          accent="green"
          isDemo={false}
        />
      </div>

      {/* Main Workspace Grid: Left Filter Sidebar | Center Interactive Canvas | Right Detail Drawer */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {filtersOpen && (
          <div className="xl:col-span-3">
            <GraphFilterSidebar
              filters={filters}
              onChangeFilter={handleFilterChange}
              onResetFilters={handleResetFilters}
              summary={summary}
              showWarnings={showWarnings}
              onToggleWarnings={setShowWarnings}
            />
          </div>
        )}

        <div
          className={
            filtersOpen && selection.type
              ? "xl:col-span-6"
              : filtersOpen
                ? "xl:col-span-9"
                : selection.type
                  ? "xl:col-span-8"
                  : "xl:col-span-12"
          }
        >
          <div className="ts-glass-card overflow-hidden rounded-2xl">
            {/* Canvas Toolbar */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#303039] bg-[#241D2B]/45 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setFiltersOpen((v) => !v)}
                  className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                    filtersOpen
                      ? "border-[#8B5CF6]/55 bg-[#8B5CF6]/15 text-[#F5F3F7]"
                      : "border-[#303039] bg-[#17151B] text-[#96919F] hover:text-[#F5F3F7]"
                  }`}
                >
                  <SlidersHorizontal className="h-3.5 w-3.5" />
                  <span>{filtersOpen ? "Hide Filters" : "Show Filters"}</span>
                </button>

                {graphPayload?.truncated && (
                  <div className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2 py-1 text-[11px] text-[#96919F]">
                    <button
                      type="button"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                      className="rounded p-0.5 hover:text-[#F5F3F7] disabled:opacity-40"
                    >
                      <ChevronLeft className="h-3.5 w-3.5" />
                    </button>
                    <span>
                      Page {page} ({edges.length}/{summary.filtered_edges})
                    </span>
                    <button
                      type="button"
                      disabled={!graphPayload.truncated}
                      onClick={() => setPage((p) => p + 1)}
                      className="rounded p-0.5 hover:text-[#F5F3F7] disabled:opacity-40"
                    >
                      <ChevronRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => zoomIn({ duration: 200 })}
                  title="Zoom In"
                  className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-xs text-[#F5F3F7] transition hover:border-[#8B5CF6]"
                >
                  <ZoomIn className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">Zoom In</span>
                </button>
                <button
                  type="button"
                  onClick={() => zoomOut({ duration: 200 })}
                  title="Zoom Out"
                  className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-xs text-[#F5F3F7] transition hover:border-[#8B5CF6]"
                >
                  <ZoomOut className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">Zoom Out</span>
                </button>
                <button
                  type="button"
                  onClick={() => fitView({ padding: 0.2, duration: 250 })}
                  title="Fit Graph to Screen"
                  className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-xs text-[#F5F3F7] transition hover:border-[#8B5CF6]"
                >
                  <Maximize2 className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">Fit Screen</span>
                </button>
                <button
                  type="button"
                  onClick={handleResetLayout}
                  title="Reset Node Layout"
                  className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-xs text-[#F5F3F7] transition hover:border-[#8B5CF6]"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">Reset Layout</span>
                </button>
                <button
                  type="button"
                  disabled={!selectedInvestigationId || exportingGraphML}
                  onClick={async () => {
                    if (!selectedInvestigationId) return;
                    setExportingGraphML(true);
                    setError("");
                    setFeedback("");
                    try {
                      await downloadInvestigationGraphML(selectedInvestigationId, {
                        ...filters,
                        includeWarnings: showWarnings,
                      });
                      setFeedback("GraphML (.graphml) exported with nodes, edges, confidence labels, and evidence references.");
                    } catch (err) {
                      setError(err?.message || "GraphML export failed.");
                    } finally {
                      setExportingGraphML(false);
                    }
                  }}
                  title="Export GraphML"
                  className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2.5 py-1 text-xs font-semibold text-[#F5F3F7] transition hover:bg-[#8B5CF6]/25 disabled:opacity-50 cursor-pointer"
                >
                  {exportingGraphML ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-[#A855F7]" />
                  ) : (
                    <Download className="h-3.5 w-3.5 text-[#A855F7]" />
                  )}
                  <span>Export GraphML</span>
                </button>
                <button
                  type="button"
                  onClick={loadGraph}
                  title="Refresh Graph"
                  className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-xs text-[#F5F3F7] transition hover:border-[#8B5CF6]"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            {/* Interactive Canvas / States */}
            <div className="relative h-[540px] w-full bg-[#08070C] sm:h-[620px]">
              {!selectedInvestigationId ? (
                <div className="flex h-full items-center justify-center p-6">
                  <EmptyState
                    icon={Share2}
                    title="No Investigation Selected"
                    description="Create or select an authorized investigation to explore its evidence and correlation graph."
                  />
                </div>
              ) : loading ? (
                <div className="flex h-full items-center justify-center p-6">
                  <LoadingState message="Building traceable investigation graph..." />
                </div>
              ) : nodes.length === 0 ? (
                <div className="flex h-full items-center justify-center p-6">
                  <EmptyState
                    icon={Share2}
                    title={
                      filtersApplied
                        ? "No Graph Items Match Current Filters"
                        : "No Evidence Records in Investigation"
                    }
                    description={
                      filtersApplied
                        ? "Adjust or reset your sidebar filters to view the full investigation graph."
                        : "Save OSINT results to the Evidence Ledger and run Correlation Analysis to map technical relationships."
                    }
                    action={
                      filtersApplied ? (
                        <button
                          type="button"
                          onClick={handleResetFilters}
                          className="ts-btn-primary rounded-xl px-4 py-2 text-xs font-semibold text-white"
                        >
                          Reset Filters
                        </button>
                      ) : null
                    }
                  />
                </div>
              ) : (
                <ReactFlow
                  nodes={nodes}
                  edges={edges}
                  nodeTypes={NODE_TYPES}
                  edgeTypes={EDGE_TYPES}
                  onNodesChange={onNodesChange}
                  onEdgesChange={onEdgesChange}
                  onNodeClick={(_, node) => handleSelectNode(node)}
                  onEdgeClick={(_, edge) => handleOpenEdge(edge.data)}
                  onPaneClick={() => {
                    setSelection({ type: null, id: null });
                    setEdgeDetail(null);
                  }}
                  forceColorMode="dark"
                  fitView
                  fitViewOptions={{ padding: 0.22 }}
                  minZoom={0.2}
                  maxZoom={2}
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
                      NODE_TYPE_META[n.data?.nodeType]?.accentHex || "#8B5CF6"
                    }
                    maskColor="rgba(8, 7, 12, 0.72)"
                    className="!border !border-[#303039] !bg-[#17151B]"
                  />
                </ReactFlow>
              )}
            </div>
          </div>
        </div>

        {selection.type && (
          <div className="xl:col-span-3">
            <GraphDetailDrawer
              investigationId={selectedInvestigationId}
              selectedType={selection.type}
              nodeData={selectedNodeObj?.data || null}
              nodeEvidenceDetails={nodeEvidenceDetails}
              nodeEvidenceLoading={nodeEvidenceLoading}
              edgeDetail={edgeDetail}
              edgeLoading={edgeLoading}
              allNodesMap={nodesMap}
              allWarnings={graphPayload?.warnings || []}
              canEdit={canEditCase}
              onSelectNodeById={handleSelectNodeById}
              onSubmitReview={handleSubmitReview}
              onClose={() => {
                setSelection({ type: null, id: null });
                setEdgeDetail(null);
              }}
            />
          </div>
        )}
      </div>

      <GraphLegend />
    </div>
  );
}

export function InvestigationGraphPage() {
  return (
    <ReactFlowProvider>
      <InvestigationGraphWorkspaceInner />
    </ReactFlowProvider>
  );
}
