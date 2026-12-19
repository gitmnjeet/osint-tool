import React, { useCallback, useEffect, useMemo, useState } from "react";
import { StyleSheet, Text, TextInput, TouchableOpacity, View } from "react-native";
import { AlertTriangle, ChevronRight, Share2 } from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import {
  EmptyStateView,
  ErrorStateView,
  LoadingStateView,
} from "../components/StateViews";
import { StatusPill } from "../components/StatusPill";
import { getInvestigationGraph } from "../services/graphService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";

/**
 * Mobile-friendly Relationship Graph Explorer:
 * Uses paginated backend graph nodes & edges with touch-friendly node selection
 * and detail drilldown so large graphs stay fast and legible on small Android screens.
 */
export function InvestigationGraphScreen({ route, navigation }) {
  const { investigationId } = route.params;

  const [graph, setGraph] = useState(null);
  const [search, setSearch] = useState("");
  const [confidenceFilter, setConfidenceFilter] = useState("ALL");
  const [edgeTypeFilter, setEdgeTypeFilter] = useState("ALL");
  const [selectedNodeId, setSelectedNodeId] = useState(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  const loadGraph = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError("");
      try {
        const res = await getInvestigationGraph(investigationId, {
          confidence: confidenceFilter,
          edgeType: edgeTypeFilter,
          search,
          pageSize: 100,
        });
        setGraph(res);
        if (res.nodes?.length > 0 && !selectedNodeId) {
          setSelectedNodeId(res.nodes[0].id);
        }
      } catch (err) {
        setError(err?.message || "Failed to load investigation graph.");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [investigationId, confidenceFilter, edgeTypeFilter, search, selectedNodeId]
  );

  useEffect(() => {
    loadGraph(false);
  }, [loadGraph]);

  const nodesMap = useMemo(() => {
    const map = new Map();
    for (const n of graph?.nodes || []) map.set(n.id, n);
    return map;
  }, [graph]);

  const selectedNode = selectedNodeId ? nodesMap.get(selectedNodeId) : null;
  const connectedEdges = useMemo(() => {
    if (!selectedNode) return [];
    return (graph?.edges || []).filter(
      (e) => e.source === selectedNode.id || e.target === selectedNode.id
    );
  }, [graph, selectedNode]);

  return (
    <ScreenShell refreshing={refreshing} onRefresh={() => loadGraph(true)}>
      <GlassCard highlighted style={{ gap: 8 }}>
        <View style={styles.rowBetween}>
          <Text style={commonStyles.headingMd}>Graph Explorer</Text>
          <StatusPill
            label={`${graph?.summary?.filtered_nodes ?? 0} nodes · ${graph?.summary?.filtered_edges ?? 0} edges`}
            tone="ACTIVE"
            icon={Share2}
          />
        </View>
        <Text style={commonStyles.mutedText}>
          Select any indicator node to inspect connected correlation edges, warnings, and linked Evidence Ledger records.
        </Text>

        <TextInput
          value={search}
          onChangeText={setSearch}
          placeholder="Filter indicator value..."
          placeholderTextColor={COLORS.textSecondary}
          style={commonStyles.input}
        />

        <View style={styles.chipRow}>
          {["ALL", "HIGH", "MEDIUM", "LOW"].map((c) => (
            <TouchableOpacity
              key={c}
              onPress={() => setConfidenceFilter(c)}
              style={[styles.chip, confidenceFilter === c && styles.chipActive]}
            >
              <Text style={styles.chipText}>{c}</Text>
            </TouchableOpacity>
          ))}
        </View>

        <View style={styles.chipRow}>
          {["ALL", "SHARED_IP", "DNS_MATCH", "CERTIFICATE_OVERLAP", "URL_DOMAIN_LINK", "FILE_HASH_MATCH"].map(
            (et) => (
              <TouchableOpacity
                key={et}
                onPress={() => setEdgeTypeFilter(et)}
                style={[styles.chip, edgeTypeFilter === et && styles.chipActive]}
              >
                <Text style={styles.chipText}>{et.replace(/_/g, " ")}</Text>
              </TouchableOpacity>
            )
          )}
        </View>
      </GlassCard>

      {error ? (
        <ErrorStateView message={error} onRetry={() => loadGraph(false)} />
      ) : loading ? (
        <LoadingStateView message="Loading graph topology..." />
      ) : (graph?.nodes || []).length === 0 ? (
        <EmptyStateView
          title="No Graph Nodes Available"
          description="Save evidence and run Correlation Analysis to explore indicator relationships."
        />
      ) : (
        <>
          {/* Node Picker List */}
          <Text style={commonStyles.headingMd}>
            Indicator Nodes ({graph.nodes.length})
          </Text>
          <View style={styles.nodeRow}>
            {graph.nodes.map((node) => {
              const active = node.id === selectedNode?.id;
              return (
                <TouchableOpacity
                  key={node.id}
                  onPress={() => setSelectedNodeId(node.id)}
                  style={[styles.nodeChip, active && styles.nodeChipActive]}
                >
                  <Text style={styles.nodeChipType}>{node.node_type}</Text>
                  <Text style={styles.nodeChipValue} numberOfLines={1}>
                    {node.indicator_value}
                  </Text>
                </TouchableOpacity>
              );
            })}
          </View>

          {/* Selected Node Detail & Edges */}
          {selectedNode && (
            <GlassCard style={{ gap: 10 }}>
              <View style={styles.rowBetween}>
                <StatusPill label={selectedNode.node_type} tone="ACTIVE" />
                {selectedNode.confidence && (
                  <StatusPill label={selectedNode.confidence} tone={selectedNode.confidence} />
                )}
              </View>
              <Text selectable style={commonStyles.monoText}>
                {selectedNode.normalized_value}
              </Text>
              <Text style={commonStyles.mutedText}>
                Evidence IDs: {(selectedNode.evidence_ids || []).map((id) => `#${id}`).join(", ")} · Sources:{" "}
                {(selectedNode.source_names || []).join(", ")}
              </Text>

              {selectedNode.warning_count > 0 && (
                <View style={styles.warnBox}>
                  <AlertTriangle size={14} color={COLORS.yellow} />
                  <Text style={styles.warnText}>
                    {selectedNode.warning_count} warning(s): {(selectedNode.warning_types || []).join(", ")}
                  </Text>
                </View>
              )}

              <TouchableOpacity
                onPress={() =>
                  navigation.navigate("EvidenceLedger", { investigationId })
                }
                style={commonStyles.outlineButton}
              >
                <Text style={commonStyles.outlineButtonText}>Inspect in Evidence Ledger</Text>
                <ChevronRight size={15} color={COLORS.textPrimary} />
              </TouchableOpacity>

              <Text style={[commonStyles.headingSm, { marginTop: 4 }]}>
                Connected Relationships ({connectedEdges.length})
              </Text>
              {connectedEdges.length === 0 ? (
                <Text style={commonStyles.mutedText}>No filtered relationships attached to this node.</Text>
              ) : (
                connectedEdges.map((edge) => {
                  const otherId =
                    edge.source === selectedNode.id ? edge.target : edge.source;
                  const otherNode = nodesMap.get(otherId);
                  return (
                    <TouchableOpacity
                      key={edge.id}
                      onPress={() => setSelectedNodeId(otherId)}
                      style={styles.edgeCard}
                    >
                      <View style={styles.rowBetween}>
                        <Text style={commonStyles.headingSm}>{edge.edge_label}</Text>
                        <StatusPill label={edge.confidence} tone={edge.confidence} />
                      </View>
                      <Text style={commonStyles.monoText} numberOfLines={1}>
                        ↔ {otherNode?.indicator_value || otherId}
                      </Text>
                      <Text style={commonStyles.mutedText}>
                        {edge.supporting_evidence_count} evidence · {edge.has_warning ? "Warning flagged" : "No warnings"}
                      </Text>
                    </TouchableOpacity>
                  );
                })
              )}
            </GlassCard>
          )}
        </>
      )}
    </ScreenShell>
  );
}

const styles = StyleSheet.create({
  rowBetween: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  chipRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
  },
  chip: {
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 999,
    backgroundColor: COLORS.secondary,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  chipActive: {
    borderColor: COLORS.primary,
    backgroundColor: "rgba(139, 92, 246, 0.25)",
  },
  chipText: {
    color: COLORS.textPrimary,
    fontSize: 10.5,
    fontWeight: "600",
  },
  nodeRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
  },
  nodeChip: {
    backgroundColor: COLORS.card,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    paddingHorizontal: 10,
    paddingVertical: 8,
    minWidth: "47%",
    flex: 1,
  },
  nodeChipActive: {
    borderColor: COLORS.pink,
    backgroundColor: COLORS.secondary,
  },
  nodeChipType: {
    color: COLORS.secondaryAccent,
    fontSize: 10,
    fontWeight: "700",
  },
  nodeChipValue: {
    color: COLORS.textPrimary,
    fontFamily: "monospace",
    fontSize: 12,
    marginTop: 2,
  },
  edgeCard: {
    backgroundColor: COLORS.secondary,
    borderRadius: 12,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 12,
    gap: 4,
  },
  warnBox: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    backgroundColor: "rgba(245, 158, 11, 0.14)",
    borderRadius: 10,
    padding: 8,
  },
  warnText: {
    color: COLORS.yellow,
    fontSize: 11.5,
    flex: 1,
  },
});
