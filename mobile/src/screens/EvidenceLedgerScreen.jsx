import React, { useCallback, useEffect, useState } from "react";
import { Modal, ScrollView, StyleSheet, Text, TouchableOpacity, View } from "react-native";
import { ShieldCheck, X } from "lucide-react-native";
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
  getEvidenceDetail,
  getVerificationHistory,
  listEvidence,
  verifyEvidenceIntegrity,
} from "../services/evidenceService";
import { getInvestigationDetail } from "../services/investigationService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";
import { formatUtcShort, truncateHash } from "../utils/formatters";

export function EvidenceLedgerScreen({ route }) {
  const { investigationId } = route.params;
  const { canEditInvestigation } = useAuth();

  const [investigation, setInvestigation] = useState(null);
  const [items, setItems] = useState([]);
  const [history, setHistory] = useState([]);
  const [ledgerStatus, setLedgerStatus] = useState("INTACT");
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [selectedDetail, setSelectedDetail] = useState(null);

  const canVerify = canEditInvestigation(investigation);

  const loadLedger = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError("");
      try {
        const [invRes, evRes, histRes] = await Promise.all([
          getInvestigationDetail(investigationId),
          listEvidence(investigationId, { page: 1, pageSize: 40 }),
          getVerificationHistory(investigationId),
        ]);
        setInvestigation(invRes);
        setItems(evRes.items || []);
        setLedgerStatus(evRes.ledger_status || "INTACT");
        setHistory(histRes.items || []);
      } catch (err) {
        setError(err?.message || "Unable to load Evidence Ledger.");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [investigationId]
  );

  useEffect(() => {
    loadLedger(false);
  }, [loadLedger]);

  const handleOpenDetail = async (evidenceId) => {
    try {
      const detail = await getEvidenceDetail(investigationId, evidenceId);
      setSelectedDetail(detail);
    } catch (err) {
      setError(err?.message || "Failed to load evidence details.");
    }
  };

  const handleVerify = async () => {
    if (!canVerify) return;
    setVerifying(true);
    setError("");
    try {
      await verifyEvidenceIntegrity(investigationId);
      await loadLedger(false);
    } catch (err) {
      setError(err?.message || "Integrity verification failed.");
    } finally {
      setVerifying(false);
    }
  };

  return (
    <ScreenShell refreshing={refreshing} onRefresh={() => loadLedger(true)}>
      <GlassCard highlighted style={{ gap: 10 }}>
        <View style={styles.rowBetween}>
          <View style={{ flex: 1 }}>
            <Text style={commonStyles.headingMd}>Evidence Ledger</Text>
            <Text style={commonStyles.mutedText}>
              {investigation?.case_reference || `Case #${investigationId}`} · Hash-chained artifacts
            </Text>
          </View>
          <StatusPill label={ledgerStatus} tone={ledgerStatus} icon={ShieldCheck} />
        </View>

        {canVerify ? (
          <TouchableOpacity
            onPress={handleVerify}
            disabled={verifying}
            style={[commonStyles.primaryButton, verifying && { opacity: 0.6 }]}
          >
            <ShieldCheck size={16} color="#FFFFFF" />
            <Text style={commonStyles.primaryButtonText}>
              {verifying ? "Verifying Chain..." : "Verify Chain Integrity"}
            </Text>
          </TouchableOpacity>
        ) : (
          <Text style={commonStyles.mutedText}>
            Read-only mode: VIEWER accounts can inspect evidence hashes and verification history but cannot trigger write verification checkpoints.
          </Text>
        )}
      </GlassCard>

      {error ? (
        <ErrorStateView message={error} onRetry={() => loadLedger(false)} />
      ) : loading ? (
        <LoadingStateView message="Loading evidence hash chain..." />
      ) : items.length === 0 ? (
        <EmptyStateView
          title="Evidence Ledger Empty"
          description="Save OSINT connector findings or APK static artifacts to begin the tamper-evident hash chain."
        />
      ) : (
        <>
          {items.map((ev) => (
            <TouchableOpacity key={ev.id} onPress={() => handleOpenDetail(ev.id)}>
              <GlassCard style={{ gap: 6 }}>
                <View style={styles.rowBetween}>
                  <Text style={commonStyles.monoText}>
                    Evidence #{ev.id} · {ev.source_name}
                  </Text>
                  <StatusPill
                    label={ev.integrity_status || ledgerStatus}
                    tone={ev.integrity_status || ledgerStatus}
                  />
                </View>
                <Text style={commonStyles.headingSm}>{ev.original_indicator}</Text>
                <Text style={commonStyles.mutedText}>
                  Content: {truncateHash(ev.content_hash)} · Chain: {truncateHash(ev.chain_hash)}
                </Text>
                <Text style={commonStyles.mutedText}>
                  {formatUtcShort(ev.collected_at_utc)}
                </Text>
              </GlassCard>
            </TouchableOpacity>
          ))}

          {/* Verification History */}
          <Text style={[commonStyles.headingMd, { marginTop: 6 }]}>
            Verification History ({history.length})
          </Text>
          {history.length === 0 ? (
            <Text style={commonStyles.mutedText}>No verification runs logged yet.</Text>
          ) : (
            history.slice(0, 6).map((h) => (
              <GlassCard key={h.id} style={{ gap: 4 }}>
                <View style={styles.rowBetween}>
                  <StatusPill label={h.verification_status} tone={h.verification_status} />
                  <Text style={commonStyles.mutedText}>
                    {formatUtcShort(h.verified_at_utc)}
                  </Text>
                </View>
                <Text style={commonStyles.mutedText}>{h.verification_summary}</Text>
              </GlassCard>
            ))
          )}
        </>
      )}

      {/* Evidence Detail Modal */}
      <Modal visible={Boolean(selectedDetail)} animationType="slide" transparent>
        <View style={styles.modalBackdrop}>
          <GlassCard style={{ maxHeight: "86%", gap: 10 }}>
            <View style={styles.rowBetween}>
              <Text style={commonStyles.headingMd}>
                Evidence #{selectedDetail?.id} Detail
              </Text>
              <TouchableOpacity onPress={() => setSelectedDetail(null)}>
                <X size={20} color={COLORS.textSecondary} />
              </TouchableOpacity>
            </View>
            {selectedDetail && (
              <ScrollView style={{ maxHeight: 480 }} contentContainerStyle={{ gap: 8 }}>
                <StatusPill
                  label={selectedDetail.integrity_status || ledgerStatus}
                  tone={selectedDetail.integrity_status || ledgerStatus}
                />
                <Text style={commonStyles.mutedText}>Indicator</Text>
                <Text selectable style={commonStyles.monoText}>
                  {selectedDetail.original_indicator}
                </Text>
                <Text style={commonStyles.mutedText}>
                  Source: {selectedDetail.source_name} ({selectedDetail.evidence_type})
                </Text>
                <Text style={commonStyles.mutedText}>
                  Ref: {selectedDetail.source_reference}
                </Text>
                <Text style={commonStyles.mutedText}>
                  Collected: {formatUtcShort(selectedDetail.collected_at_utc)}
                </Text>
                <Text style={commonStyles.mutedText}>SHA-256 Content Hash</Text>
                <Text selectable style={commonStyles.monoText}>
                  {selectedDetail.content_hash}
                </Text>
                <Text style={commonStyles.mutedText}>Previous Chain Hash</Text>
                <Text selectable style={commonStyles.monoText}>
                  {selectedDetail.previous_chain_hash}
                </Text>
                <Text style={commonStyles.mutedText}>Current Chain Hash</Text>
                <Text selectable style={commonStyles.monoText}>
                  {selectedDetail.chain_hash}
                </Text>
              </ScrollView>
            )}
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
  modalBackdrop: {
    flex: 1,
    backgroundColor: "rgba(8, 7, 12, 0.88)",
    justifyContent: "center",
    padding: 16,
  },
});
