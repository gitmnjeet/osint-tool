import React, { useEffect, useState } from "react";
import { StyleSheet, Text, TextInput, TouchableOpacity, View } from "react-native";
import { Database, Radar } from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import {
  EmptyStateView,
  ErrorStateView,
  LoadingStateView,
} from "../components/StateViews";
import { StatusPill } from "../components/StatusPill";
import { useAuth } from "../hooks/useAuth";
import { createEvidenceFromOsint } from "../services/evidenceService";
import { listInvestigations } from "../services/investigationService";
import { fetchOsintSources, runOsintLookup } from "../services/osintService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";
import { formatUtcShort } from "../utils/formatters";

const INDICATOR_TYPES = ["AUTO", "DOMAIN", "IP_ADDRESS", "URL", "FILE_HASH"];

export function OsintLookupScreen({ route }) {
  const { canEditInvestigation } = useAuth();
  const routeCaseId = route?.params?.investigationId || "";
  const routeValue = route?.params?.indicatorValue || "";
  const routeType = route?.params?.indicatorType || "AUTO";

  const [investigations, setInvestigations] = useState([]);
  const [selectedCaseId, setSelectedCaseId] = useState(String(routeCaseId || ""));
  const [indicatorValue, setIndicatorValue] = useState(routeValue);
  const [indicatorType, setIndicatorType] = useState(routeType);
  const [sources, setSources] = useState([]);

  const [loadingInit, setLoadingInit] = useState(true);
  const [running, setRunning] = useState(false);
  const [lookupResult, setLookupResult] = useState(null);
  const [savedIds, setSavedIds] = useState({});
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    const init = async () => {
      setLoadingInit(true);
      try {
        const [invRes, srcRes] = await Promise.all([
          listInvestigations({ pageSize: 25 }),
          fetchOsintSources(),
        ]);
        if (!cancelled) {
          const items = invRes.items || [];
          setInvestigations(items);
          setSources(srcRes.sources || []);
          if (!routeCaseId && items.length > 0) {
            setSelectedCaseId(String(items[0].id));
          }
        }
      } catch (err) {
        if (!cancelled) setError(err?.message || "Failed to initialize OSINT workspace.");
      } finally {
        if (!cancelled) setLoadingInit(false);
      }
    };
    init();
    return () => {
      cancelled = true;
    };
  }, [routeCaseId]);

  const selectedInvestigation = investigations.find(
    (inv) => String(inv.id) === String(selectedCaseId)
  );
  const canSave = canEditInvestigation(selectedInvestigation);

  const handleManualLookup = async () => {
    if (!indicatorValue.trim()) {
      setError("Enter a technical indicator (domain, IP, URL, or file hash).");
      return;
    }
    setRunning(true);
    setError("");
    try {
      const res = await runOsintLookup({
        investigationId: selectedCaseId || null,
        identifierValue: indicatorValue,
        identifierType: indicatorType,
      });
      setLookupResult(res);
    } catch (err) {
      setError(err?.message || "OSINT lookup failed.");
    } finally {
      setRunning(false);
    }
  };

  const handleSaveEvidence = async (resultId) => {
    if (!selectedCaseId || !canSave) return;
    try {
      const saved = await createEvidenceFromOsint(selectedCaseId, resultId);
      setSavedIds((prev) => ({ ...prev, [resultId]: saved.id }));
    } catch (err) {
      setError(err?.message || "Failed to save OSINT result to Evidence Ledger.");
    }
  };

  return (
    <ScreenShell>
      <Text style={commonStyles.headingLg}>Passive OSINT Lookup</Text>

      <GlassCard style={{ gap: 10 }}>
        <Text style={commonStyles.mutedText}>
          Select an authorized case and manually run passive technical connectors. External lookups never fire automatically.
        </Text>

        {/* Investigation chips */}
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

        <TextInput
          value={indicatorValue}
          onChangeText={setIndicatorValue}
          placeholder="example.org, 8.8.8.8, https://..., or SHA-256"
          placeholderTextColor={COLORS.textSecondary}
          autoCapitalize="none"
          autoCorrect={false}
          style={commonStyles.input}
        />

        <View style={styles.chipRow}>
          {INDICATOR_TYPES.map((tp) => (
            <TouchableOpacity
              key={tp}
              onPress={() => setIndicatorType(tp)}
              style={[styles.chip, indicatorType === tp && styles.chipActive]}
            >
              <Text style={styles.chipText}>{tp}</Text>
            </TouchableOpacity>
          ))}
        </View>

        <TouchableOpacity
          onPress={handleManualLookup}
          disabled={running || loadingInit}
          style={[commonStyles.primaryButton, running && { opacity: 0.6 }]}
        >
          <Radar size={16} color="#FFFFFF" />
          <Text style={commonStyles.primaryButtonText}>
            {running ? "Querying Public Connectors..." : "Run Passive OSINT Lookup"}
          </Text>
        </TouchableOpacity>

        <Text style={commonStyles.mutedText}>
          Available backend connectors: {sources.map((s) => s.source_name).join(", ") || "Loading..."}
        </Text>
      </GlassCard>

      {error ? <ErrorStateView message={error} /> : null}

      {running ? (
        <LoadingStateView message="Running passive technical enrichment..." />
      ) : !lookupResult ? (
        <EmptyStateView
          title="No Lookup Executed"
          description="Tap Run Passive OSINT Lookup above to retrieve public DNS, RDAP, crt.sh, or threat-intel metadata."
        />
      ) : (
        <View style={{ gap: 10 }}>
          <Text style={commonStyles.headingMd}>
            Results ({(lookupResult.results || []).length})
          </Text>
          {(lookupResult.results || []).map((res) => {
            const eligible =
              res.lookup_status === "SUCCESS" || res.lookup_status === "NO_MATCH";
            const savedEvId = savedIds[res.id];
            return (
              <GlassCard key={res.id} style={{ gap: 6 }}>
                <View style={styles.rowBetween}>
                  <Text style={commonStyles.headingSm}>{res.source_name.toUpperCase()}</Text>
                  <StatusPill label={res.lookup_status} tone={res.lookup_status} />
                </View>
                <Text style={commonStyles.mutedText}>
                  {formatUtcShort(res.collected_at_utc)}
                </Text>
                <Text style={commonStyles.monoText} numberOfLines={2}>
                  Ref: {res.source_reference}
                </Text>
                {res.error_message ? (
                  <Text style={{ color: COLORS.pink, fontSize: 12 }}>{res.error_message}</Text>
                ) : null}

                {canSave && eligible && selectedCaseId && (
                  <TouchableOpacity
                    onPress={() => handleSaveEvidence(res.id)}
                    disabled={Boolean(savedEvId)}
                    style={[
                      commonStyles.outlineButton,
                      savedEvId && { borderColor: COLORS.success },
                    ]}
                  >
                    <Database size={14} color={savedEvId ? COLORS.success : COLORS.primary} />
                    <Text style={commonStyles.outlineButtonText}>
                      {savedEvId ? `Saved as Evidence #${savedEvId}` : "Save to Evidence Ledger"}
                    </Text>
                  </TouchableOpacity>
                )}
              </GlassCard>
            );
          })}
        </View>
      )}
    </ScreenShell>
  );
}

const styles = StyleSheet.create({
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
  rowBetween: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
});
