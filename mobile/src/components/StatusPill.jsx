import React from "react";
import { StyleSheet, Text, View } from "react-native";
import { COLORS } from "../theme/colors";

const TONE_STYLES = {
  HIGH: { bg: "rgba(34, 197, 94, 0.16)", border: "rgba(34, 197, 94, 0.45)", text: COLORS.success },
  INTACT: { bg: "rgba(34, 197, 94, 0.16)", border: "rgba(34, 197, 94, 0.45)", text: COLORS.success },
  VALID: { bg: "rgba(34, 197, 94, 0.16)", border: "rgba(34, 197, 94, 0.45)", text: COLORS.success },
  SUCCESS: { bg: "rgba(34, 197, 94, 0.16)", border: "rgba(34, 197, 94, 0.45)", text: COLORS.success },
  FINALIZED: { bg: "rgba(34, 197, 94, 0.16)", border: "rgba(34, 197, 94, 0.45)", text: COLORS.success },
  ACTIVE: { bg: "rgba(139, 92, 246, 0.18)", border: "rgba(139, 92, 246, 0.5)", text: "#C4B5FD" },
  MEDIUM: { bg: "rgba(139, 92, 246, 0.18)", border: "rgba(139, 92, 246, 0.5)", text: "#C4B5FD" },
  LOW: { bg: "rgba(245, 158, 11, 0.16)", border: "rgba(245, 185, 66, 0.5)", text: COLORS.yellow },
  DRAFT: { bg: "rgba(245, 158, 11, 0.16)", border: "rgba(245, 185, 66, 0.5)", text: COLORS.yellow },
  WARNING: { bg: "rgba(245, 158, 11, 0.16)", border: "rgba(245, 185, 66, 0.5)", text: COLORS.yellow },
  TAMPER_DETECTED: { bg: "rgba(236, 72, 153, 0.18)", border: "rgba(236, 72, 153, 0.55)", text: COLORS.pink },
  CHAIN_BROKEN: { bg: "rgba(236, 72, 153, 0.18)", border: "rgba(236, 72, 153, 0.55)", text: COLORS.pink },
  ERROR: { bg: "rgba(236, 72, 153, 0.18)", border: "rgba(236, 72, 153, 0.55)", text: COLORS.pink },
  DEFAULT: { bg: COLORS.secondary, border: COLORS.border, text: COLORS.textSecondary },
};

export function StatusPill({ label, tone = null, icon: Icon = null }) {
  const key = String(tone || label || "DEFAULT").toUpperCase();
  const cfg = TONE_STYLES[key] || TONE_STYLES.DEFAULT;

  return (
    <View style={[styles.pill, { backgroundColor: cfg.bg, borderColor: cfg.border }]}>
      {Icon && <Icon size={12} color={cfg.text} />}
      <Text style={[styles.text, { color: cfg.text }]} numberOfLines={1}>
        {label}
      </Text>
    </View>
  );
}

const styles = StyleSheet.create({
  pill: {
    flexDirection: "row",
    alignItems: "center",
    alignSelf: "flex-start",
    gap: 5,
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
    borderWidth: 1,
  },
  text: {
    fontSize: 11,
    fontWeight: "700",
  },
});
