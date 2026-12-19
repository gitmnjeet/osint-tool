import React from "react";
import { StyleSheet, View } from "react-native";
import { COLORS } from "../theme/colors";

export function GlassCard({ children, style, highlighted = false }) {
  return (
    <View
      style={[
        styles.card,
        highlighted && styles.highlighted,
        style,
      ]}
    >
      {children}
    </View>
  );
}

const styles = StyleSheet.create({
  card: {
    backgroundColor: COLORS.card,
    borderRadius: 16,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 15,
  },
  highlighted: {
    borderColor: "rgba(139, 92, 246, 0.55)",
    backgroundColor: "#1B1626",
  },
});
