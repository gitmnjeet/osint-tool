import React from "react";
import { StyleSheet, Text, View } from "react-native";
import { COLORS } from "../theme/colors";

export function StatTile({ label, value, caption = "", accent = COLORS.primary, icon: Icon = null }) {
  return (
    <View style={styles.tile}>
      <View style={styles.row}>
        <Text style={styles.label} numberOfLines={1}>
          {label}
        </Text>
        {Icon && (
          <View style={[styles.iconBox, { borderColor: `${accent}55`, backgroundColor: `${accent}20` }]}>
            <Icon size={15} color={accent} />
          </View>
        )}
      </View>
      <Text style={styles.value} numberOfLines={1}>
        {value}
      </Text>
      {caption ? (
        <Text style={styles.caption} numberOfLines={2}>
          {caption}
        </Text>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  tile: {
    flex: 1,
    minWidth: "46%",
    backgroundColor: COLORS.card,
    borderRadius: 16,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 14,
    gap: 6,
  },
  row: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  label: {
    color: COLORS.textSecondary,
    fontSize: 11,
    fontWeight: "700",
    textTransform: "uppercase",
    letterSpacing: 0.5,
    flex: 1,
  },
  iconBox: {
    width: 28,
    height: 28,
    borderRadius: 8,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  value: {
    color: COLORS.textPrimary,
    fontSize: 22,
    fontWeight: "800",
  },
  caption: {
    color: COLORS.textSecondary,
    fontSize: 11,
    lineHeight: 15,
  },
});
