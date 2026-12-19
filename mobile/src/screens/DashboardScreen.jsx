import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Text, TouchableOpacity, View } from "react-native";
import {
  AlertTriangle,
  Database,
  FolderSearch,
  GitCompare,
  ShieldCheck,
  Sparkles,
} from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import {
  EmptyStateView,
  ErrorStateView,
  LoadingStateView,
} from "../components/StateViews";
import { StatTile } from "../components/StatTile";
import { StatusPill } from "../components/StatusPill";
import { useAuth } from "../hooks/useAuth";
import { listCorrelations } from "../services/correlationService";
import { listEvidence } from "../services/evidenceService";
import { listInvestigations } from "../services/investigationService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";
import { formatUtcShort } from "../utils/formatters";

export function DashboardScreen({ navigation }) {
  const { user } = useAuth();
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [metrics, setMetrics] = useState({
    totalInvestigations: 0,
    evidenceCount: 0,
    correlationCount: 0,
    warningCount: 0,
    integrityStatus: "NO_DATA",
  });
  const [recentCases, setRecentCases] = useState([]);
  const [recentActivity, setRecentActivity] = useState([]);

  const loadDashboard = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    setError("");

    try {
      const invRes = await listInvestigations({ includeArchived: false, pageSize: 20 });
      const cases = invRes.items || [];
      setRecentCases(cases.slice(0, 5));

      if (cases.length === 0) {
        setMetrics({
          totalInvestigations: invRes.total || 0,
          evidenceCount: 0,
          correlationCount: 0,
          warningCount: 0,
          integrityStatus: "NO_DATA",
        });
        setRecentActivity([]);
        return;
      }

      // Aggregate real backend metrics across top authorized cases
      const sampleCases = cases.slice(0, 8);
      const perCaseStats = await Promise.all(
        sampleCases.map(async (c) => {
          const [evRes, corrRes] = await Promise.all([
            listEvidence(c.id, { page: 1, pageSize: 5 }).catch(() => null),
            listCorrelations(c.id, { page: 1, pageSize: 5 }).catch(() => null),
          ]);
          return { caseItem: c, evRes, corrRes };
        })
      );

      let evidenceCount = 0;
      let correlationCount = 0;
      let warningCount = 0;
      let integrityStatus = "INTACT";
      const activities = [];

      for (const { caseItem, evRes, corrRes } of perCaseStats) {
        if (evRes) {
          evidenceCount += evRes.total || 0;
          const st = evRes.ledger_status;
          if (st && st !== "INTACT" && integrityStatus === "INTACT") {
            integrityStatus = st;
          }
          for (const ev of (evRes.items || []).slice(0, 2)) {
            activities.push({
              id: `ev-${ev.id}`,
              caseId: caseItem.id,
              caseRef: caseItem.case_reference,
              label: `Evidence #${ev.id} (${ev.source_name}) · ${ev.original_indicator}`,
              ts: ev.created_at,
            });
          }
        }
        if (corrRes?.summary) {
          correlationCount += corrRes.summary.total_relationships || 0;
          warningCount += corrRes.summary.total_warnings || 0;
        }
      }

      activities.sort((a, b) => new Date(b.ts) - new Date(a.ts));

      setMetrics({
        totalInvestigations: invRes.total || cases.length,
        evidenceCount,
        correlationCount,
        warningCount,
        integrityStatus: evidenceCount === 0 ? "NO_EVIDENCE" : integrityStatus,
      });
      setRecentActivity(activities.slice(0, 6));
    } catch (err) {
      setError(err?.message || "Failed to load dashboard metrics.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard(false);
  }, [loadDashboard]);

  return (
    <ScreenShell refreshing={refreshing} onRefresh={() => loadDashboard(true)}>
      {/* Welcome Banner */}
      <GlassCard highlighted style={{ gap: 6 }}>
        <View style={styles.headerRow}>
          <View style={{ flex: 1 }}>
            <Text style={commonStyles.headingLg}>Investigation Overview</Text>
            <Text style={[commonStyles.mutedText, { marginTop: 2 }]}>
              {user?.full_name} · {user?.role} · Live backend telemetry
            </Text>
          </View>
          <StatusPill
            label={metrics.integrityStatus}
            tone={metrics.integrityStatus}
            icon={ShieldCheck}
          />
        </View>
      </GlassCard>

      {error ? (
        <ErrorStateView message={error} onRetry={() => loadDashboard(false)} />
      ) : loading ? (
        <LoadingStateView message="Syncing investigation metrics..." />
      ) : (
        <>
          {/* Real Backend Metrics Grid */}
          <View style={styles.grid}>
            <StatTile
              label="Investigations"
              value={metrics.totalInvestigations}
              caption="Authorized active cases"
              accent={COLORS.primary}
              icon={FolderSearch}
            />
            <StatTile
              label="Evidence"
              value={metrics.evidenceCount}
              caption="Hash-chained records"
              accent={COLORS.success}
              icon={Database}
            />
            <StatTile
              label="Correlations"
              value={metrics.correlationCount}
              caption="Rule-based overlaps"
              accent={COLORS.magenta}
              icon={GitCompare}
            />
            <StatTile
              label="Warnings"
              value={metrics.warningCount}
              caption="False-link alerts"
              accent={COLORS.orange}
              icon={AlertTriangle}
            />
          </View>

          {/* Quick Actions */}
          <View style={styles.quickRow}>
            <TouchableOpacity
              onPress={() => navigation.navigate("OsintLookup")}
              style={[commonStyles.outlineButton, { flex: 1 }]}
            >
              <Text style={commonStyles.outlineButtonText}>OSINT Lookup</Text>
            </TouchableOpacity>
            <TouchableOpacity
              onPress={() => navigation.navigate("CopilotTab")}
              style={[commonStyles.primaryButton, { flex: 1 }]}
            >
              <Sparkles size={15} color="#FFFFFF" />
              <Text style={commonStyles.primaryButtonText}>AI Copilot</Text>
            </TouchableOpacity>
          </View>

          {/* Recent Investigations */}
          <View style={{ gap: 10 }}>
            <Text style={commonStyles.headingMd}>Recent Investigations</Text>
            {recentCases.length === 0 ? (
              <EmptyStateView
                title="No Investigations Found"
                description="Create an investigation in the Cases tab to start collecting OSINT, APK, and evidence data."
              />
            ) : (
              recentCases.map((item) => (
                <TouchableOpacity
                  key={item.id}
                  onPress={() =>
                    navigation.navigate("InvestigationDetail", {
                      investigationId: item.id,
                    })
                  }
                >
                  <GlassCard style={{ gap: 6 }}>
                    <View style={styles.rowBetween}>
                      <Text style={commonStyles.monoText}>{item.case_reference}</Text>
                      <StatusPill label={item.status} tone={item.status} />
                    </View>
                    <Text style={commonStyles.headingSm}>{item.case_title}</Text>
                    <Text style={commonStyles.mutedText} numberOfLines={2}>
                      {item.investigation_purpose}
                    </Text>
                  </GlassCard>
                </TouchableOpacity>
              ))
            )}
          </View>

          {/* Recent Activity */}
          <View style={{ gap: 10 }}>
            <Text style={commonStyles.headingMd}>Recent Evidence Activity</Text>
            {recentActivity.length === 0 ? (
              <EmptyStateView
                title="No Recent Evidence"
                description="Evidence preserved from OSINT lookups or static APK analysis will appear here."
              />
            ) : (
              recentActivity.map((act) => (
                <TouchableOpacity
                  key={act.id}
                  onPress={() =>
                    navigation.navigate("EvidenceLedger", {
                      investigationId: act.caseId,
                    })
                  }
                >
                  <GlassCard style={{ gap: 4 }}>
                    <View style={styles.rowBetween}>
                      <Text style={commonStyles.monoText}>{act.caseRef}</Text>
                      <Text style={commonStyles.mutedText}>{formatUtcShort(act.ts)}</Text>
                    </View>
                    <Text style={commonStyles.bodyText}>{act.label}</Text>
                  </GlassCard>
                </TouchableOpacity>
              ))
            )}
          </View>
        </>
      )}
    </ScreenShell>
  );
}

const styles = StyleSheet.create({
  headerRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 10,
  },
  grid: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 12,
  },
  quickRow: {
    flexDirection: "row",
    gap: 10,
  },
  rowBetween: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
});
