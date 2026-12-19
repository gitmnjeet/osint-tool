import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Text, TouchableOpacity, View } from "react-native";
import * as DocumentPicker from "expo-document-picker";
import { Database, Radar, ShieldAlert, Smartphone, Upload } from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import {
  EmptyStateView,
  ErrorStateView,
  LoadingStateView,
} from "../components/StateViews";
import { StatusPill } from "../components/StatusPill";
import { useAuth } from "../hooks/useAuth";
import {
  getApkAnalysisDetail,
  listApkAnalyses,
  saveApkEvidence,
  uploadAndAnalyzeApk,
} from "../services/apkService";
import { getInvestigationDetail } from "../services/investigationService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";
import { formatBytes } from "../utils/formatters";

export function ApkAnalysisScreen({ route, navigation }) {
  const { investigationId } = route.params;
  const { canEditInvestigation } = useAuth();

  const [investigation, setInvestigation] = useState(null);
  const [analyses, setAnalyses] = useState([]);
  const [activeDetail, setActiveDetail] = useState(null);
  const [pickedFile, setPickedFile] = useState(null);
  const [uploadPct, setUploadPct] = useState(0);

  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");

  const canEdit = canEditInvestigation(investigation);

  const loadApks = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [invRes, listRes] = await Promise.all([
        getInvestigationDetail(investigationId),
        listApkAnalyses(investigationId),
      ]);
      setInvestigation(invRes);
      const items = listRes.items || [];
      setAnalyses(items);
      if (items[0]?.id) {
        const detail = await getApkAnalysisDetail(investigationId, items[0].id);
        setActiveDetail(detail);
      }
    } catch (err) {
      setError(err?.message || "Failed to load APK analyses.");
    } finally {
      setLoading(false);
    }
  }, [investigationId]);

  useEffect(() => {
    loadApks();
  }, [loadApks]);

  const handlePickApk = async () => {
    setError("");
    setFeedback("");
    try {
      const res = await DocumentPicker.getDocumentAsync({
        type: ["application/vnd.android.package-archive", "*/*"],
        copyToCacheDirectory: true,
      });
      if (res.canceled || !res.assets?.length) return;
      const asset = res.assets[0];
      if (!String(asset.name || "").toLowerCase().endsWith(".apk")) {
        setError("Only .apk archives are accepted for static analysis.");
        return;
      }
      setPickedFile(asset);
    } catch (err) {
      setError(err?.message || "Document picker failed.");
    }
  };

  const handleUpload = async () => {
    if (!pickedFile || !canEdit) return;
    setUploading(true);
    setUploadPct(0);
    setError("");
    setFeedback("");
    try {
      const detail = await uploadAndAnalyzeApk(investigationId, pickedFile, (pct) =>
        setUploadPct(pct)
      );
      setActiveDetail(detail);
      setPickedFile(null);
      setFeedback(`Static analysis complete for ${detail.original_filename}.`);
      await loadApks();
    } catch (err) {
      setError(err?.message || "APK static analysis failed.");
    } finally {
      setUploading(false);
    }
  };

  const handleSaveIndicator = async (indicatorId) => {
    if (!activeDetail || !canEdit) return;
    try {
      await saveApkEvidence(investigationId, activeDetail.id, {
        target: "INDICATOR",
        indicatorId,
      });
      const updated = await getApkAnalysisDetail(investigationId, activeDetail.id);
      setActiveDetail(updated);
      setFeedback("Extracted indicator preserved in Evidence Ledger.");
    } catch (err) {
      setError(err?.message || "Failed to save indicator.");
    }
  };

  return (
    <ScreenShell>
      <GlassCard highlighted style={{ gap: 8 }}>
        <View style={styles.rowBetween}>
          <Text style={commonStyles.headingMd}>APK Static Analysis</Text>
          <ShieldAlert size={18} color={COLORS.primary} />
        </View>
        <Text style={commonStyles.mutedText}>
          Static inspection only. Uploaded APKs are never installed or executed on device or server, and extracted destinations are never contacted automatically.
        </Text>

        {canEdit ? (
          <View style={{ gap: 10, marginTop: 4 }}>
            <TouchableOpacity onPress={handlePickApk} style={commonStyles.outlineButton}>
              <Smartphone size={15} color={COLORS.secondaryAccent} />
              <Text style={commonStyles.outlineButtonText}>
                {pickedFile
                  ? `${pickedFile.name} (${formatBytes(pickedFile.size || 0)})`
                  : "Pick .apk Archive"}
              </Text>
            </TouchableOpacity>

            <TouchableOpacity
              onPress={handleUpload}
              disabled={!pickedFile || uploading}
              style={[commonStyles.primaryButton, (!pickedFile || uploading) && { opacity: 0.55 }]}
            >
              <Upload size={15} color="#FFFFFF" />
              <Text style={commonStyles.primaryButtonText}>
                {uploading ? `Uploading & Analyzing (${uploadPct}%)...` : "Run Static Analysis"}
              </Text>
            </TouchableOpacity>
          </View>
        ) : (
          <Text style={commonStyles.mutedText}>
            Read-only mode: VIEWER accounts cannot upload APKs.
          </Text>
        )}
      </GlassCard>

      {error ? <ErrorStateView message={error} /> : null}
      {feedback ? (
        <GlassCard style={{ borderColor: COLORS.success }}>
          <Text style={{ color: COLORS.success, fontSize: 12, fontWeight: "600" }}>
            {feedback}
          </Text>
        </GlassCard>
      ) : null}

      {loading ? (
        <LoadingStateView message="Loading APK analysis findings..." />
      ) : !activeDetail ? (
        <EmptyStateView
          title="No APK Analyses"
          description={
            analyses.length === 0
              ? "Pick an authorized .apk file above to inspect metadata, permissions, and infrastructure strings."
              : "Select an APK analysis."
          }
        />
      ) : (
        <View style={{ gap: 12 }}>
          <GlassCard style={{ gap: 6 }}>
            <View style={styles.rowBetween}>
              <Text style={commonStyles.headingMd}>
                {activeDetail.package_name || activeDetail.original_filename}
              </Text>
              <StatusPill label={activeDetail.validation_status} tone={activeDetail.validation_status} />
            </View>
            <Text style={commonStyles.mutedText}>
              Version: {activeDetail.version_name || "N/A"} ({activeDetail.version_code || "?"}) · SDK {activeDetail.min_sdk || "?"}–{activeDetail.target_sdk || "?"} · {formatBytes(activeDetail.file_size_bytes)}
            </Text>
            <Text style={commonStyles.mutedText}>SHA-256 Digest</Text>
            <Text selectable style={commonStyles.monoText}>
              {activeDetail.sha256_hash}
            </Text>
          </GlassCard>

          <Text style={commonStyles.headingMd}>
            Permission Findings ({(activeDetail.permission_findings || []).length})
          </Text>
          {(activeDetail.permission_findings || []).map((pf) => (
            <GlassCard key={pf.id} style={{ gap: 4 }}>
              <View style={styles.rowBetween}>
                <Text style={[commonStyles.monoText, { flex: 1 }]} numberOfLines={1}>
                  {pf.permission_name}
                </Text>
                <StatusPill label={pf.severity} tone={pf.severity === "HIGH" ? "TAMPER_DETECTED" : "LOW"} />
              </View>
              <Text style={commonStyles.bodyText}>{pf.rationale}</Text>
              <Text style={commonStyles.mutedText}>{pf.limitation}</Text>
            </GlassCard>
          ))}

          <Text style={commonStyles.headingMd}>
            Extracted Indicators ({(activeDetail.extracted_indicators || []).length})
          </Text>
          {(activeDetail.extracted_indicators || []).map((ind) => (
            <GlassCard key={ind.id} style={{ gap: 8 }}>
              <View style={styles.rowBetween}>
                <StatusPill label={ind.indicator_type} tone="ACTIVE" />
                <Text style={commonStyles.mutedText}>{ind.source_location}</Text>
              </View>
              <Text selectable style={commonStyles.monoText}>
                {ind.normalized_value}
              </Text>
              <View style={styles.actionRow}>
                {canEdit && (
                  <TouchableOpacity
                    disabled={Boolean(ind.evidence_record_id)}
                    onPress={() => handleSaveIndicator(ind.id)}
                    style={[commonStyles.outlineButton, { flex: 1 }]}
                  >
                    <Database size={14} color={COLORS.success} />
                    <Text style={commonStyles.outlineButtonText}>
                      {ind.evidence_record_id ? `Evidence #${ind.evidence_record_id}` : "Save Evidence"}
                    </Text>
                  </TouchableOpacity>
                )}
                <TouchableOpacity
                  onPress={() =>
                    navigation.navigate("OsintLookup", {
                      investigationId,
                      indicatorValue: ind.normalized_value,
                      indicatorType: ind.indicator_type,
                    })
                  }
                  style={[commonStyles.outlineButton, { flex: 1 }]}
                >
                  <Radar size={14} color={COLORS.magenta} />
                  <Text style={commonStyles.outlineButtonText}>Investigate</Text>
                </TouchableOpacity>
              </View>
            </GlassCard>
          ))}
        </View>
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
    gap: 8,
  },
});
