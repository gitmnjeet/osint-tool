import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Text, TouchableOpacity, View } from "react-native";
import { Download, Eye, Plus } from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import {
  EmptyStateView,
  ErrorStateView,
  LoadingStateView,
} from "../components/StateViews";
import { StatusPill } from "../components/StatusPill";
import { useAuth } from "../hooks/useAuth";
import { getInvestigationDetail } from "../services/investigationService";
import {
  exportAndShareReport,
  generateReport,
  listAllAccessibleReports,
  listInvestigationReports,
} from "../services/reportService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";
import { formatUtcShort } from "../utils/formatters";

export function ReportsScreen({ route, navigation }) {
  const investigationId = route?.params?.investigationId || null;
  const { user, canEditInvestigation } = useAuth();

  const [investigation, setInvestigation] = useState(null);
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [exportingKey, setExportingKey] = useState("");
  const [error, setError] = useState("");

  const canGenerate = investigationId
    ? canEditInvestigation(investigation)
    : user?.role !== "VIEWER";

  const loadReports = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError("");
      try {
        if (investigationId) {
          const [invRes, repRes] = await Promise.all([
            getInvestigationDetail(investigationId),
            listInvestigationReports(investigationId),
          ]);
          setInvestigation(invRes);
          setReports(repRes.items || []);
        } else {
          const repRes = await listAllAccessibleReports();
          setReports(repRes.items || []);
        }
      } catch (err) {
        setError(err?.message || "Failed to load investigation reports.");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [investigationId]
  );

  useEffect(() => {
    loadReports(false);
  }, [loadReports]);

  const handleGenerate = async () => {
    if (!investigationId || !canGenerate) return;
    setGenerating(true);
    setError("");
    try {
      const created = await generateReport(investigationId, { status: "DRAFT" });
      await loadReports(false);
      navigation.navigate("ReportPreview", {
        investigationId: created.investigation_id,
        reportId: created.id,
      });
    } catch (err) {
      setError(err?.message || "Report generation failed.");
    } finally {
      setGenerating(false);
    }
  };

  const handleExport = async (item, fmt) => {
    const key = `${item.id}-${fmt}`;
    setExportingKey(key);
    setError("");
    try {
      await exportAndShareReport(item.investigation_id, item.id, fmt);
    } catch (err) {
      setError(err?.message || `Failed to share ${fmt.toUpperCase()} export.`);
    } finally {
      setExportingKey("");
    }
  };

  return (
    <ScreenShell refreshing={refreshing} onRefresh={() => loadReports(true)}>
      <View style={styles.rowBetween}>
        <Text style={commonStyles.headingLg}>Reports</Text>
        {investigationId && canGenerate && (
          <TouchableOpacity
            onPress={handleGenerate}
            disabled={generating}
            style={[commonStyles.primaryButton, { minHeight: 38, paddingHorizontal: 12 }]}
          >
            <Plus size={15} color="#FFFFFF" />
            <Text style={commonStyles.primaryButtonText}>
              {generating ? "Compiling..." : "Generate"}
            </Text>
          </TouchableOpacity>
        )}
      </View>

      {error ? (
        <ErrorStateView message={error} onRetry={() => loadReports(false)} />
      ) : loading ? (
        <LoadingStateView message="Loading persisted reports..." />
      ) : reports.length === 0 ? (
        <EmptyStateView
          title="No Reports Generated"
          description="Open an investigation to compile a 9-section report with PDF, JSON, and CSV exports."
        />
      ) : (
        reports.map((rep) => (
          <GlassCard key={rep.id} style={{ gap: 8 }}>
            <View style={styles.rowBetween}>
              <Text style={commonStyles.monoText}>
                RPT-{rep.id} · {rep.case_reference || `Case #${rep.investigation_id}`}
              </Text>
              <StatusPill label={rep.status} tone={rep.status} />
            </View>
            <Text style={commonStyles.headingSm}>{rep.title}</Text>
            <Text style={commonStyles.mutedText}>
              {formatUtcShort(rep.generated_at_utc)} · Integrity: {rep.integrity_status}
            </Text>
            <View style={styles.actionRow}>
              <TouchableOpacity
                onPress={() =>
                  navigation.navigate("ReportPreview", {
                    investigationId: rep.investigation_id,
                    reportId: rep.id,
                  })
                }
                style={[commonStyles.outlineButton, { flex: 1 }]}
              >
                <Eye size={14} color={COLORS.primary} />
                <Text style={commonStyles.outlineButtonText}>Preview</Text>
              </TouchableOpacity>
              {["pdf", "json", "csv"].map((fmt) => (
                <TouchableOpacity
                  key={fmt}
                  disabled={exportingKey === `${rep.id}-${fmt}`}
                  onPress={() => handleExport(rep, fmt)}
                  style={[commonStyles.outlineButton, { paddingHorizontal: 10 }]}
                >
                  <Download size={13} color={COLORS.secondaryAccent} />
                  <Text style={commonStyles.outlineButtonText}>{fmt.toUpperCase()}</Text>
                </TouchableOpacity>
              ))}
            </View>
          </GlassCard>
        ))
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
  actionRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
    marginTop: 4,
  },
});
