import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Text, TouchableOpacity, View } from "react-native";
import {
  Database,
  FileText,
  GitCompare,
  Radar,
  Share2,
  Smartphone,
  Sparkles,
  Users,
} from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import {
  ErrorStateView,
  LoadingStateView,
} from "../components/StateViews";
import { StatusPill } from "../components/StatusPill";
import { listEvidence } from "../services/evidenceService";
import {
  getInvestigationDetail,
  listInvestigationIdentifiers,
} from "../services/investigationService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";
import { formatUtcShort } from "../utils/formatters";

export function InvestigationDetailScreen({ route, navigation }) {
  const { investigationId } = route.params;
  const [detail, setDetail] = useState(null);
  const [identifiers, setIdentifiers] = useState([]);
  const [recentEvidence, setRecentEvidence] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  const loadAll = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError("");
      try {
        const [caseRes, idRes, evRes] = await Promise.all([
          getInvestigationDetail(investigationId),
          listInvestigationIdentifiers(investigationId),
          listEvidence(investigationId, { page: 1, pageSize: 5 }),
        ]);
        setDetail(caseRes);
        setIdentifiers(idRes.items || []);
        setRecentEvidence(evRes.items || []);
      } catch (err) {
        setError(err?.message || "Unable to load investigation details.");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [investigationId]
  );

  useEffect(() => {
    loadAll(false);
  }, [loadAll]);

  const moduleShortcuts = [
    { label: "Evidence Ledger", screen: "EvidenceLedger", icon: Database, color: COLORS.success },
    { label: "OSINT Lookup", screen: "OsintLookup", icon: Radar, color: COLORS.primary },
    { label: "Correlations", screen: "CorrelationFindings", icon: GitCompare, color: COLORS.magenta },
    { label: "Graph Explorer", screen: "InvestigationGraph", icon: Share2, color: COLORS.secondaryAccent },
    { label: "APK Analysis", screen: "ApkAnalysis", icon: Smartphone, color: COLORS.pink },
    { label: "Reports & Export", screen: "Reports", icon: FileText, color: COLORS.yellow },
    { label: "AI Copilot", screen: "CopilotWorkspace", icon: Sparkles, color: COLORS.info },
  ];

  return (
    <ScreenShell refreshing={refreshing} onRefresh={() => loadAll(true)}>
      {error ? (
        <ErrorStateView message={error} onRetry={() => loadAll(false)} />
      ) : loading || !detail ? (
        <LoadingStateView message="Loading case details..." />
      ) : (
        <>
          <GlassCard highlighted style={{ gap: 8 }}>
            <View style={styles.rowBetween}>
              <Text style={commonStyles.monoText}>{detail.case_reference}</Text>
              <StatusPill label={detail.status} tone={detail.status} />
            </View>
            <Text style={commonStyles.headingLg}>{detail.case_title}</Text>
            <Text style={commonStyles.bodyText}>{detail.case_description}</Text>
            <Text style={[commonStyles.mutedText, { marginTop: 4 }]}>
              Authorized Purpose: {detail.investigation_purpose}
            </Text>
            <Text style={commonStyles.mutedText}>
              Created: {formatUtcShort(detail.created_at)}
            </Text>
          </GlassCard>

          {/* Module Navigation Grid */}
          <Text style={commonStyles.headingMd}>Investigation Workspaces</Text>
          <View style={styles.grid}>
            {moduleShortcuts.map(({ label, screen, icon: Icon, color }) => (
              <TouchableOpacity
                key={screen}
                onPress={() => navigation.navigate(screen, { investigationId: detail.id })}
                style={styles.shortcutTile}
              >
                <Icon size={18} color={color} />
                <Text style={styles.shortcutText}>{label}</Text>
              </TouchableOpacity>
            ))}
          </View>

          {/* Members */}
          <GlassCard style={{ gap: 8 }}>
            <View style={styles.rowLeft}>
              <Users size={16} color={COLORS.primary} />
              <Text style={commonStyles.headingSm}>
                Assigned Members ({(detail.members || []).length})
              </Text>
            </View>
            {(detail.members || []).length === 0 ? (
              <Text style={commonStyles.mutedText}>Creator-only case access.</Text>
            ) : (
              detail.members.map((m) => (
                <View key={m.id} style={styles.memberRow}>
                  <Text style={commonStyles.bodyText}>
                    {m.user?.full_name || `User #${m.user_id}`}
                  </Text>
                  <StatusPill label={m.permission} tone="ACTIVE" />
                </View>
              ))
            )}
          </GlassCard>

          {/* Validated Identifiers */}
          <GlassCard style={{ gap: 8 }}>
            <Text style={commonStyles.headingSm}>
              Case Identifiers ({identifiers.length})
            </Text>
            {identifiers.length === 0 ? (
              <Text style={commonStyles.mutedText}>No identifiers linked yet.</Text>
            ) : (
              identifiers.slice(0, 6).map((ind) => (
                <View key={ind.id} style={styles.memberRow}>
                  <Text style={[commonStyles.monoText, { flex: 1 }]} numberOfLines={1}>
                    {ind.normalized_value}
                  </Text>
                  <StatusPill label={ind.identifier_type} />
                </View>
              ))
            )}
          </GlassCard>

          {/* Recent Evidence */}
          <GlassCard style={{ gap: 8 }}>
            <Text style={commonStyles.headingSm}>
              Recent Evidence ({recentEvidence.length})
            </Text>
            {recentEvidence.length === 0 ? (
              <Text style={commonStyles.mutedText}>No evidence preserved yet.</Text>
            ) : (
              recentEvidence.map((ev) => (
                <View key={ev.id} style={styles.memberRow}>
                  <Text style={[commonStyles.bodyText, { flex: 1 }]} numberOfLines={1}>
                    #{ev.id} · {ev.source_name} · {ev.original_indicator}
                  </Text>
                  <StatusPill label={ev.integrity_status || "INTACT"} tone="INTACT" />
                </View>
              ))
            )}
          </GlassCard>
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
  rowLeft: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  grid: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 10,
  },
  shortcutTile: {
    width: "48%",
    backgroundColor: COLORS.card,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 14,
    padding: 14,
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
  },
  shortcutText: {
    color: COLORS.textPrimary,
    fontSize: 12.5,
    fontWeight: "600",
    flex: 1,
  },
  memberRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
    paddingVertical: 6,
    borderTopWidth: 1,
    borderTopColor: "rgba(48, 48, 57, 0.6)",
  },
});
