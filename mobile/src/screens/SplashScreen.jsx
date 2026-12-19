import React from "react";
import { ActivityIndicator, StyleSheet, Text, View } from "react-native";
import { Shield } from "lucide-react-native";
import { COLORS } from "../theme/colors";

export function SplashScreen() {
  return (
    <View style={styles.container}>
      <View style={styles.logoBox}>
        <Shield size={40} color={COLORS.secondaryAccent} />
      </View>
      <Text style={styles.title}>TraceSutra</Text>
      <Text style={styles.subtitle}>Investigator OSINT Companion</Text>
      <ActivityIndicator size="small" color={COLORS.primary} style={{ marginTop: 28 }} />
      <Text style={styles.caption}>Restoring encrypted session...</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: COLORS.bg,
    alignItems: "center",
    justifyContent: "center",
    padding: 24,
  },
  logoBox: {
    width: 82,
    height: 82,
    borderRadius: 24,
    backgroundColor: COLORS.secondary,
    borderWidth: 1,
    borderColor: "rgba(139, 92, 246, 0.55)",
    alignItems: "center",
    justifyContent: "center",
  },
  title: {
    marginTop: 18,
    color: COLORS.textPrimary,
    fontSize: 28,
    fontWeight: "800",
    letterSpacing: -0.4,
  },
  subtitle: {
    marginTop: 4,
    color: COLORS.textSecondary,
    fontSize: 13,
    fontWeight: "500",
  },
  caption: {
    marginTop: 12,
    color: COLORS.textSecondary,
    fontSize: 12,
  },
});
