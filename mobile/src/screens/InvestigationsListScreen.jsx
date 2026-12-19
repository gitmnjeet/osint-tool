import React, { useCallback, useEffect, useState } from "react";
import {
  Modal,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from "react-native";
import { Plus, Search, X } from "lucide-react-native";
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
  createInvestigation,
  listInvestigations,
} from "../services/investigationService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";

const STATUS_FILTERS = ["ALL", "ACTIVE", "IN_REVIEW", "COMPLETED", "ARCHIVED"];

export function InvestigationsListScreen({ navigation }) {
  const { user } = useAuth();
  const canCreate = user?.role !== "VIEWER";

  const [items, setItems] = useState([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  const [modalOpen, setModalOpen] = useState(false);
  const [caseTitle, setCaseTitle] = useState("");
  const [caseRef, setCaseRef] = useState("");
  const [purpose, setPurpose] = useState("");
  const [description, setDescription] = useState("");
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState("");

  const loadCases = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError("");
      try {
        const res = await listInvestigations({
          search,
          status: statusFilter,
          includeArchived: statusFilter === "ARCHIVED" || statusFilter === "ALL",
        });
        setItems(res.items || []);
      } catch (err) {
        setError(err?.message || "Failed to load investigations.");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [search, statusFilter]
  );

  useEffect(() => {
    loadCases(false);
  }, [loadCases]);

  const handleCreate = async () => {
    if (!caseTitle.trim() || !caseRef.trim() || !purpose.trim() || !description.trim()) {
      setCreateErr("All fields are required, including an authorized investigation purpose.");
      return;
    }
    setCreating(true);
    setCreateErr("");
    try {
      const created = await createInvestigation({
        case_title: caseTitle.trim(),
        case_reference: caseRef.trim().toUpperCase(),
        investigation_purpose: purpose.trim(),
        case_description: description.trim(),
      });
      setModalOpen(false);
      setCaseTitle("");
      setCaseRef("");
      setPurpose("");
      setDescription("");
      await loadCases(false);
      navigation.navigate("InvestigationDetail", { investigationId: created.id });
    } catch (err) {
      setCreateErr(err?.message || "Could not create investigation.");
    } finally {
      setCreating(false);
    }
  };

  return (
    <ScreenShell refreshing={refreshing} onRefresh={() => loadCases(true)}>
      <View style={styles.topRow}>
        <Text style={commonStyles.headingLg}>Investigations</Text>
        {canCreate && (
          <TouchableOpacity
            onPress={() => setModalOpen(true)}
            style={[commonStyles.primaryButton, { minHeight: 40, paddingHorizontal: 14 }]}
          >
            <Plus size={16} color="#FFFFFF" />
            <Text style={commonStyles.primaryButtonText}>New Case</Text>
          </TouchableOpacity>
        )}
      </View>

      {/* Search Bar */}
      <View style={styles.searchWrap}>
        <Search size={16} color={COLORS.textSecondary} />
        <TextInput
          value={search}
          onChangeText={setSearch}
          placeholder="Search case title or reference..."
          placeholderTextColor={COLORS.textSecondary}
          style={styles.searchInput}
        />
      </View>

      {/* Status Filter Chips */}
      <View style={styles.chipRow}>
        {STATUS_FILTERS.map((st) => (
          <TouchableOpacity
            key={st}
            onPress={() => setStatusFilter(st)}
            style={[styles.chip, statusFilter === st && styles.chipActive]}
          >
            <Text style={[styles.chipText, statusFilter === st && styles.chipTextActive]}>
              {st}
            </Text>
          </TouchableOpacity>
        ))}
      </View>

      {error ? (
        <ErrorStateView message={error} onRetry={() => loadCases(false)} />
      ) : loading ? (
        <LoadingStateView message="Loading authorized investigations..." />
      ) : items.length === 0 ? (
        <EmptyStateView
          title="No Matching Investigations"
          description="Try another filter or create a new authorized investigation."
        />
      ) : (
        items.map((item) => (
          <TouchableOpacity
            key={item.id}
            onPress={() =>
              navigation.navigate("InvestigationDetail", {
                investigationId: item.id,
              })
            }
          >
            <GlassCard style={{ gap: 6 }}>
              <View style={styles.topRow}>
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

      {/* Create Modal */}
      <Modal visible={modalOpen} animationType="slide" transparent>
        <View style={styles.modalBackdrop}>
          <GlassCard style={styles.modalCard}>
            <View style={styles.topRow}>
              <Text style={commonStyles.headingMd}>New Authorized Investigation</Text>
              <TouchableOpacity onPress={() => setModalOpen(false)}>
                <X size={20} color={COLORS.textSecondary} />
              </TouchableOpacity>
            </View>
            {createErr ? (
              <Text style={{ color: COLORS.pink, fontSize: 12 }}>{createErr}</Text>
            ) : null}
            <TextInput
              value={caseRef}
              onChangeText={setCaseRef}
              placeholder="Case Reference (e.g. CASE-2026-09)"
              placeholderTextColor={COLORS.textSecondary}
              autoCapitalize="characters"
              style={commonStyles.input}
            />
            <TextInput
              value={caseTitle}
              onChangeText={setCaseTitle}
              placeholder="Investigation Title"
              placeholderTextColor={COLORS.textSecondary}
              style={commonStyles.input}
            />
            <TextInput
              value={purpose}
              onChangeText={setPurpose}
              placeholder="Authorized Investigation Purpose"
              placeholderTextColor={COLORS.textSecondary}
              style={commonStyles.input}
            />
            <TextInput
              value={description}
              onChangeText={setDescription}
              placeholder="Scope & Case Description"
              placeholderTextColor={COLORS.textSecondary}
              multiline
              numberOfLines={3}
              style={[commonStyles.input, { minHeight: 80, textAlignVertical: "top" }]}
            />
            <TouchableOpacity
              onPress={handleCreate}
              disabled={creating}
              style={[commonStyles.primaryButton, creating && { opacity: 0.6 }]}
            >
              <Text style={commonStyles.primaryButtonText}>
                {creating ? "Creating..." : "Create Investigation"}
              </Text>
            </TouchableOpacity>
          </GlassCard>
        </View>
      </Modal>
    </ScreenShell>
  );
}

const styles = StyleSheet.create({
  topRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  searchWrap: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    backgroundColor: COLORS.card,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    paddingHorizontal: 12,
    minHeight: 44,
  },
  searchInput: {
    flex: 1,
    color: COLORS.textPrimary,
    fontSize: 13,
    paddingVertical: 8,
  },
  chipRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
  },
  chip: {
    paddingHorizontal: 11,
    paddingVertical: 6,
    borderRadius: 999,
    backgroundColor: COLORS.card,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  chipActive: {
    backgroundColor: "rgba(139, 92, 246, 0.25)",
    borderColor: COLORS.primary,
  },
  chipText: {
    color: COLORS.textSecondary,
    fontSize: 11,
    fontWeight: "600",
  },
  chipTextActive: {
    color: COLORS.textPrimary,
  },
  modalBackdrop: {
    flex: 1,
    backgroundColor: "rgba(8, 7, 12, 0.85)",
    justifyContent: "center",
    padding: 16,
  },
  modalCard: {
    gap: 12,
  },
});
