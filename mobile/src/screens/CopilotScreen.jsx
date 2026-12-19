import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Text, TextInput, TouchableOpacity, View } from "react-native";
import { Send, Sparkles } from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import {
  EmptyStateView,
  ErrorStateView,
  LoadingStateView,
} from "../components/StateViews";
import { StatusPill } from "../components/StatusPill";
import {
  getCopilotHistory,
  requestCopilotSummary,
  sendCopilotMessage,
} from "../services/copilotService";
import { listInvestigations } from "../services/investigationService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";

const QUICK_PROMPTS = [
  "Summarize the current investigation.",
  "Explain why two indicators are connected.",
  "Identify possible false-link warnings.",
  "Summarize APK permission findings.",
  "Explain the current Evidence Ledger integrity status.",
];

export function CopilotScreen({ route, navigation }) {
  const paramCaseId = route?.params?.investigationId || "";
  const [investigations, setInvestigations] = useState([]);
  const [selectedCaseId, setSelectedCaseId] = useState(String(paramCaseId || ""));
  const [messages, setMessages] = useState([]);
  const [providerStatus, setProviderStatus] = useState(null);
  const [prompt, setPrompt] = useState("");

  const [loading, setLoading] = useState(true);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    const init = async () => {
      try {
        const res = await listInvestigations({ pageSize: 20 });
        if (!cancelled) {
          const items = res.items || [];
          setInvestigations(items);
          if (!paramCaseId && items.length > 0) {
            setSelectedCaseId(String(items[0].id));
          }
        }
      } catch (err) {
        if (!cancelled) setError(err?.message || "Failed to load cases.");
      }
    };
    init();
    return () => {
      cancelled = true;
    };
  }, [paramCaseId]);

  const loadHistory = useCallback(async () => {
    if (!selectedCaseId) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const res = await getCopilotHistory(selectedCaseId);
      setMessages(res.items || []);
      setProviderStatus(res.provider_status || null);
    } catch (err) {
      setError(err?.message || "Failed to load Copilot history.");
    } finally {
      setLoading(false);
    }
  }, [selectedCaseId]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleAsk = async (text) => {
    const clean = String(text || "").trim();
    if (!selectedCaseId || clean.length < 2 || sending) return;
    setSending(true);
    setError("");
    try {
      await sendCopilotMessage(selectedCaseId, clean);
      setPrompt("");
      await loadHistory();
    } catch (err) {
      setError(err?.message || "Copilot request failed.");
    } finally {
      setSending(false);
    }
  };

  const handleSummary = async () => {
    if (!selectedCaseId || sending) return;
    setSending(true);
    setError("");
    try {
      await requestCopilotSummary(selectedCaseId);
      await loadHistory();
    } catch (err) {
      setError(err?.message || "Summary generation failed.");
    } finally {
      setSending(false);
    }
  };

  const navigateCitation = (cit) => {
    if (!selectedCaseId) return;
    if (cit.record_type === "EVIDENCE") {
      navigation.navigate("EvidenceLedger", { investigationId: Number(selectedCaseId) });
    } else if (cit.record_type === "CORRELATION" || cit.record_type === "WARNING") {
      navigation.navigate("CorrelationFindings", { investigationId: Number(selectedCaseId) });
    } else if (cit.record_type === "APK") {
      navigation.navigate("ApkAnalysis", { investigationId: Number(selectedCaseId) });
    }
  };

  return (
    <ScreenShell>
      <GlassCard highlighted style={{ gap: 8 }}>
        <View style={styles.rowBetween}>
          <Text style={commonStyles.headingMd}>Explainable AI Copilot</Text>
          <StatusPill label="AI-Assisted" tone="MEDIUM" icon={Sparkles} />
        </View>
        <Text style={commonStyles.mutedText}>
          {providerStatus?.provider_configured
            ? `Provider: ${providerStatus.model_label} (server-side only)`
            : "Rule-Based Explanation Mode Active (no external AI key configured on backend)"}
        </Text>

        {/* Case Switcher */}
        <View style={styles.chipRow}>
          {investigations.slice(0, 6).map((inv) => (
            <TouchableOpacity
              key={inv.id}
              onPress={() => setSelectedCaseId(String(inv.id))}
              style={[
                styles.chip,
                String(selectedCaseId) === String(inv.id) && styles.chipActive,
              ]}
            >
              <Text style={styles.chipText}>{inv.case_reference}</Text>
            </TouchableOpacity>
          ))}
        </View>

        <TouchableOpacity
          onPress={handleSummary}
          disabled={!selectedCaseId || sending}
          style={[commonStyles.primaryButton, (!selectedCaseId || sending) && { opacity: 0.55 }]}
        >
          <Sparkles size={15} color="#FFFFFF" />
          <Text style={commonStyles.primaryButtonText}>
            {sending ? "Synthesizing..." : "Draft Evidence-Based Summary"}
          </Text>
        </TouchableOpacity>
      </GlassCard>

      {/* Quick Prompts */}
      <View style={styles.chipRow}>
        {QUICK_PROMPTS.map((q) => (
          <TouchableOpacity
            key={q}
            disabled={!selectedCaseId || sending}
            onPress={() => handleAsk(q)}
            style={styles.chip}
          >
            <Text style={styles.chipText}>{q}</Text>
          </TouchableOpacity>
        ))}
      </View>

      {error ? <ErrorStateView message={error} onRetry={loadHistory} /> : null}

      {loading ? (
        <LoadingStateView message="Loading case Copilot messages..." />
      ) : messages.length === 0 ? (
        <EmptyStateView
          title="No Copilot Messages Yet"
          description="Tap Draft Evidence-Based Summary or ask an investigation-scoped question below."
        />
      ) : (
        messages.map((msg) => (
          <GlassCard
            key={msg.id}
            highlighted={msg.role === "USER"}
            style={{ gap: 6 }}
          >
            <View style={styles.rowBetween}>
              <Text style={commonStyles.headingSm}>
                {msg.role === "USER" ? "Investigator" : "TraceSutra Copilot"}
              </Text>
              {msg.ai_assisted_label && (
                <StatusPill label={`AI-Assisted · ${msg.mode}`} tone="ACTIVE" />
              )}
            </View>
            <Text style={commonStyles.bodyText}>{msg.content}</Text>
            {(msg.citations || []).length > 0 && (
              <View style={styles.chipRow}>
                {msg.citations.map((cit, idx) => (
                  <TouchableOpacity
                    key={`${cit.record_type}-${cit.record_id}-${idx}`}
                    onPress={() => navigateCitation(cit)}
                    style={[styles.chip, { borderColor: COLORS.primary }]}
                  >
                    <Text style={styles.chipText}>{cit.label}</Text>
                  </TouchableOpacity>
                ))}
              </View>
            )}
            {(msg.uncertainty_notes || []).map((u, idx) => (
              <Text key={idx} style={commonStyles.mutedText}>
                Note: {u}
              </Text>
            ))}
          </GlassCard>
        ))
      )}

      {/* Ask Input */}
      <GlassCard style={{ gap: 10 }}>
        <TextInput
          value={prompt}
          onChangeText={setPrompt}
          placeholder="Ask about evidence, correlations, warnings, or integrity..."
          placeholderTextColor={COLORS.textSecondary}
          multiline
          style={[commonStyles.input, { minHeight: 56 }]}
        />
        <TouchableOpacity
          onPress={() => handleAsk(prompt)}
          disabled={!selectedCaseId || prompt.trim().length < 2 || sending}
          style={[
            commonStyles.primaryButton,
            (!selectedCaseId || prompt.trim().length < 2 || sending) && { opacity: 0.5 },
          ]}
        >
          <Send size={15} color="#FFFFFF" />
          <Text style={commonStyles.primaryButtonText}>Ask Copilot</Text>
        </TouchableOpacity>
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
});
