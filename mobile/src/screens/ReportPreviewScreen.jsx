import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Text, TextInput, TouchableOpacity, View } from "react-native";
import { Download, Save } from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import { ErrorStateView, LoadingStateView } from "../components/StateViews";
import { StatusPill } from "../components/StatusPill";
import { useAuth } from "../hooks/useAuth";
import { getInvestigationDetail } from "../services/investigationService";
import {
  exportAndShareReport,
  getReportDetail,
  updateReport,
} from "../services/reportService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";

export function ReportPreviewScreen({ route }) {
  const { investigationId, reportId } = route.params;
  const { canEditInvestigation } = useAuth();

  const [investigation, setInvestigation] = useState(null);
  const [report, setReport] = useState(null);
  const [notes, setNotes] = useState("");
  const [status, setStatus] = useState("DRAFT");

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [exporting, setExporting] = useState("");
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");

  const canEdit = canEditInvestigation(investigation);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [invRes, repRes] = await Promise.all([
        getInvestigationDetail(investigationId),
        getReportDetail(investigationId, reportId),
      ]);
      setInvestigation(invRes);
      setReport(repRes);
      setNotes(repRes.analyst_notes || "");
      setStatus(repRes.status || "DRAFT");
    } catch (err) {
      setError(err?.message || "Failed to load report preview.");
    } finally {
      setLoading(false);
    }
  }, [investigationId, reportId]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  const handleSaveNotes = async () => {
    if (!canEdit) return;
    setSaving(true);
    setError("");
    setFeedback("");
    try {
      const updated = await updateReport(investigationId, reportId, {
        analystNotes: notes,
        status,
      });
      setReport(updated);
      setFeedback("Analyst notes & report status updated.");
    } catch (err) {
      setError(err?.message || "Unable to save notes.");
    } finally {
      setSaving(false);
    }
  };

  const handleShare = async (fmt) => {
    setExporting(fmt);
    setError("");
    try {
      await exportAndShareReport(investigationId, reportId, fmt);
    } catch (err) {
      setError(err?.message || `Failed to export ${fmt.toUpperCase()}.`);
    } finally {
      setExporting("");
    }
  };

  if (loading) {
    return (
      <ScreenShell>
        <LoadingStateView message="Loading 9-section report preview..." />
      </ScreenShell>
    );
  }

  if (error && !report) {
    return (
      <ScreenShell>
        <ErrorStateView message={error} onRetry={loadDetail} />
      </ScreenShell>
    );
  }

  const sec = report?.report_data || {};
  const exec = sec.executive_summary || {};
  const scope = sec.investigation_scope || {};
  const evidence = sec.evidence_summary || [];
  const correlations = sec.correlation_findings || [];
  const apks = sec.apk_analysis_summary || [];
  const osint = sec.osint_findings || [];
  const integ = sec.integrity_and_limitations || {};

  return (
    <ScreenShell>
      <GlassCard highlighted style={{ gap: 8 }}>
        <View style={styles.rowBetween}>
          <Text style={commonStyles.monoText}>RPT-{report?.id}</Text>
          <StatusPill label={report?.status} tone={report?.status} />
        </View>
        <Text style={commonStyles.headingLg}>{report?.title}</Text>
        <View style={styles.exportRow}>
          {["pdf", "json", "csv"].map((fmt) => (
            <TouchableOpacity
              key={fmt}
              disabled={exporting === fmt}
              onPress={() => handleShare(fmt)}
              style={[
                fmt === "pdf" ? commonStyles.primaryButton : commonStyles.outlineButton,
                { flex: 1 },
              ]}
            >
              <Download size={14} color={fmt === "pdf" ? "#FFFFFF" : COLORS.textPrimary} />
              <Text
                style={
                  fmt === "pdf"
                    ? commonStyles.primaryButtonText
                    : commonStyles.outlineButtonText
                }
              >
                {exporting === fmt ? "..." : fmt.toUpperCase()}
              </Text>
            </TouchableOpacity>
          ))}
        </View>
      </GlassCard>

      {error ? <ErrorStateView message={error} /> : null}
      {feedback ? (
        <GlassCard style={{ borderColor: COLORS.success }}>
          <Text style={{ color: COLORS.success, fontSize: 12 }}>{feedback}</Text>
        </GlassCard>
      ) : null}

      <GlassCard style={{ gap: 6 }}>
        <Text style={commonStyles.headingSm}>1–3. Executive Summary & Scope</Text>
        <Text style={commonStyles.bodyText}>Purpose: {exec.investigation_purpose}</Text>
        <Text style={commonStyles.mutedText}>
          Evidence: {exec.evidence_records_count ?? 0} · Correlations: {exec.correlation_relationships_count ?? 0} · Warnings: {exec.warnings_count ?? 0} · Integrity: {exec.latest_ledger_integrity_status}
        </Text>
        <Text style={commonStyles.mutedText}>{scope.explicit_limitations}</Text>
      </GlassCard>

      <GlassCard style={{ gap: 6 }}>
        <Text style={commonStyles.headingSm}>
          4. Evidence Summary ({evidence.length})
        </Text>
        {evidence.map((ev) => (
          <View key={ev.evidence_id} style={styles.itemRow}>
            <Text style={commonStyles.bodyText}>
              #{ev.evidence_id} · {ev.source_name} · {ev.original_indicator}
            </Text>
            <Text style={commonStyles.monoText} numberOfLines={1}>
              {ev.content_hash}
            </Text>
          </View>
        ))}
      </GlassCard>

      <GlassCard style={{ gap: 6 }}>
        <Text style={commonStyles.headingSm}>
          5–7. Correlations ({correlations.length}) · APK ({apks.length}) · OSINT ({osint.length})
        </Text>
        {correlations.map((c) => (
          <Text key={c.correlation_id} style={commonStyles.mutedText}>
            • Corr #{c.correlation_id} [{c.confidence}]: {c.source_indicator} ↔ {c.target_indicator}
          </Text>
        ))}
        {apks.map((a) => (
          <Text key={a.analysis_id} style={commonStyles.mutedText}>
            • APK {a.package_name || a.original_filename} (SHA-256: {String(a.sha256_hash || "").slice(0, 14)}...)
          </Text>
        ))}
      </GlassCard>

      <GlassCard style={{ gap: 10 }}>
        <Text style={commonStyles.headingSm}>8. Analyst Notes & Conclusion</Text>
        <TextInput
          value={notes}
          onChangeText={setNotes}
          editable={canEdit}
          multiline
          numberOfLines={4}
          placeholder="Analyst observations (kept separate from system findings)..."
          placeholderTextColor={COLORS.textSecondary}
          style={[commonStyles.input, { minHeight: 90, textAlignVertical: "top" }]}
        />
        {canEdit && (
          <View style={styles.exportRow}>
            {["DRAFT", "FINALIZED"].map((st) => (
              <TouchableOpacity
                key={st}
                onPress={() => setStatus(st)}
                style={[styles.chip, status === st && styles.chipActive]}
              >
                <Text style={commonStyles.outlineButtonText}>{st}</Text>
              </TouchableOpacity>
            ))}
            <TouchableOpacity
              onPress={handleSaveNotes}
              disabled={saving}
              style={[commonStyles.primaryButton, { flex: 1 }]}
            >
              <Save size={14} color="#FFFFFF" />
              <Text style={commonStyles.primaryButtonText}>
                {saving ? "Saving..." : "Save"}
              </Text>
            </TouchableOpacity>
          </View>
        )}
      </GlassCard>

      <GlassCard style={{ gap: 6 }}>
        <Text style={commonStyles.headingSm}>9. Integrity & Limitations</Text>
        <Text style={commonStyles.bodyText}>
          Chain Status: {integ.current_chain_status}
        </Text>
        <Text style={commonStyles.mutedText}>{integ.integrity_limitations}</Text>
      </GlassCard>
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
  exportRow: {
    flexDirection: "row",
    gap: 8,
    marginTop: 6,
    alignItems: "center",
  },
  itemRow: {
    borderTopWidth: 1,
    borderTopColor: COLORS.border,
    paddingTop: 6,
    gap: 2,
  },
  chip: {
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderRadius: 10,
    backgroundColor: COLORS.secondary,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  chipActive: {
    borderColor: COLORS.primary,
    backgroundColor: "rgba(139, 92, 246, 0.25)",
  },
});
