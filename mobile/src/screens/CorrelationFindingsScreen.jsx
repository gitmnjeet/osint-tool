import React, { useCallback, useEffect, useState } from "react";
import { Modal, StyleSheet, Text, TextInput, TouchableOpacity, View } from "react-native";
import { AlertTriangle, GitCompare, Play, X } from "lucide-react-native";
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
  listCorrelations,
  listCorrelationWarnings,
  reviewCorrelation,
  runCorrelationAnalysis,
} from "../services/correlationService";
import { getInvestigationDetail } from "../services/investigationService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";

const REVIEW_OPTIONS = [
  "PENDING_REVIEW",
  "CONFIRMED",
  "NEEDS_CORROBORATION",
  "DISMISSED_FALSE_LINK",
];

export function CorrelationFindingsScreen({ route }) {
  const { investigationId } = route.params;
  const { canEditInvestigation } = useAuth();

  const [investigation, setInvestigation] = useState(null);
  const [relationships, setRelationships] = useState([]);
  const [warnings, setWarnings] = useState([]);
  const [confidenceFilter, setConfidenceFilter] = useState("ALL");

  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  const [reviewTarget, setReviewTarget] = useState(null);
  const [reviewStatus, setReviewStatus] = useState("PENDING_REVIEW");
  const [reviewNotes, setReviewNotes] = useState("");
  const [savingReview, setSavingReview] = useState(false);

  const canEdit = canEditInvestigation(investigation);

  const loadData = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError("");
      try {
        const [invRes, corrRes, warnRes] = await Promise.all([
          getInvestigationDetail(investigationId),
          listCorrelations(investigationId, {
            confidence: confidenceFilter,
            pageSize: 40,
          }),
          listCorrelationWarnings(investigationId),
        ]);
        setInvestigation(invRes);
        setRelationships(corrRes.items || []);
        setWarnings(warnRes.items || []);
      } catch (err) {
        setError(err?.message || "Failed to load correlation findings.");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [investigationId, confidenceFilter]
  );

  useEffect(() => {
    loadData(false);
  }, [loadData]);

  const handleRun = async () => {
    if (!canEdit) return;
    setRunning(true);
    setError("");
    try {
      await runCorrelationAnalysis(investigationId);
      await loadData(false);
    } catch (err) {
      setError(err?.message || "Unable to run correlation engine.");
    } finally {
      setRunning(false);
    }
  };

  const handleOpenReview = (rel) => {
    setReviewTarget(rel);
    setReviewStatus(rel.review_status || "PENDING_REVIEW");
    setReviewNotes(rel.review_notes || "");
  };

  const handleSubmitReview = async () => {
    if (!reviewTarget || !canEdit) return;
    setSavingReview(true);
    try {
      await reviewCorrelation(investigationId, reviewTarget.id, {
        reviewStatus,
        reviewNotes,
      });
      setReviewTarget(null);
      await loadData(false);
    } catch (err) {
      setError(err?.message || "Could not save analyst review.");
    } finally {
      setSavingReview(false);
    }
  };

  return (
    <ScreenShell refreshing={refreshing} onRefresh={() => loadData(true)}>
      <GlassCard highlighted style={{ gap: 10 }}>
        <View style={styles.rowBetween}>
          <View style={{ flex: 1 }}>
            <Text style={commonStyles.headingMd}>Correlation Findings</Text>
            <Text style={commonStyles.mutedText}>
              {investigation?.case_reference || `Case #${investigationId}`} · {warnings.length} warning(s)
            </Text>
          </View>
          {canEdit && (
            <TouchableOpacity
              onPress={handleRun}
              disabled={running}
              style={[commonStyles.primaryButton, { minHeight: 38, paddingHorizontal: 12 }]}
            >
              <Play size={14} color="#FFFFFF" />
              <Text style={commonStyles.primaryButtonText}>
                {running ? "Running..." : "Run"}
              </Text>
            </TouchableOpacity>
          )}
        </View>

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
      </GlassCard>

      {error ? (
        <ErrorStateView message={error} onRetry={() => loadData(false)} />
      ) : loading ? (
        <LoadingStateView message="Loading correlation relationships..." />
      ) : relationships.length === 0 ? (
        <EmptyStateView
          title="No Correlation Relationships"
          description="At least 2 eligible technical evidence records are required to evaluate correlation rules."
        />
      ) : (
        relationships.map((rel) => {
          const evIds = [
            ...new Set([
              ...(rel.source_evidence_ids || []),
              ...(rel.target_evidence_ids || []),
            ]),
          ];
          return (
            <GlassCard key={rel.id} style={{ gap: 8 }}>
              <View style={styles.rowBetween}>
                <StatusPill label={`${rel.confidence} SUPPORT`} tone={rel.confidence} icon={GitCompare} />
                <StatusPill label={rel.review_status} />
              </View>
              <Text style={commonStyles.headingSm}>{rel.rule_name}</Text>
              <Text style={commonStyles.monoText}>
                {rel.source_indicator} ↔ {rel.target_indicator}
              </Text>
              <Text style={commonStyles.mutedText}>{rel.explanation}</Text>
              <Text style={commonStyles.mutedText}>
                Supporting Evidence IDs: {evIds.map((id) => `#${id}`).join(", ")}
              </Text>

              {(rel.warnings || []).length > 0 && (
                <View style={styles.warnBox}>
                  <AlertTriangle size={14} color={COLORS.yellow} />
                  <Text style={styles.warnText}>
                    {rel.warnings.length} false-link warning(s): {rel.warnings[0].warning_type}
                  </Text>
                </View>
              )}

              {canEdit && (
                <TouchableOpacity
                  onPress={() => handleOpenReview(rel)}
                  style={commonStyles.outlineButton}
                >
                  <Text style={commonStyles.outlineButtonText}>Review Relationship</Text>
                </TouchableOpacity>
              )}
            </GlassCard>
          );
        })
      )}

      {/* Analyst Review Modal */}
      <Modal visible={Boolean(reviewTarget)} animationType="slide" transparent>
        <View style={styles.modalBackdrop}>
          <GlassCard style={{ gap: 12 }}>
            <View style={styles.rowBetween}>
              <Text style={commonStyles.headingMd}>Review Correlation #{reviewTarget?.id}</Text>
              <TouchableOpacity onPress={() => setReviewTarget(null)}>
                <X size={20} color={COLORS.textSecondary} />
              </TouchableOpacity>
            </View>
            <View style={styles.chipRow}>
              {REVIEW_OPTIONS.map((opt) => (
                <TouchableOpacity
                  key={opt}
                  onPress={() => setReviewStatus(opt)}
                  style={[styles.chip, reviewStatus === opt && styles.chipActive]}
                >
                  <Text style={styles.chipText}>{opt}</Text>
                </TouchableOpacity>
              ))}
            </View>
            <TextInput
              value={reviewNotes}
              onChangeText={setReviewNotes}
              placeholder="Analyst review rationale..."
              placeholderTextColor={COLORS.textSecondary}
              multiline
              numberOfLines={3}
              style={[commonStyles.input, { minHeight: 80, textAlignVertical: "top" }]}
            />
            <TouchableOpacity
              onPress={handleSubmitReview}
              disabled={savingReview}
              style={commonStyles.primaryButton}
            >
              <Text style={commonStyles.primaryButtonText}>
                {savingReview ? "Saving..." : "Save Analyst Review"}
              </Text>
            </TouchableOpacity>
          </GlassCard>
        </View>
      </Modal>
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
    paddingVertical: 6,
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
    fontSize: 11,
    fontWeight: "600",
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
    fontWeight: "600",
    flex: 1,
  },
  modalBackdrop: {
    flex: 1,
    backgroundColor: "rgba(8, 7, 12, 0.88)",
    justifyContent: "center",
    padding: 16,
  },
});
