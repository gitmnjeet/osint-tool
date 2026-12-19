import React from "react";
import { ActivityIndicator, StyleSheet, Text, TouchableOpacity, View } from "react-native";
import { AlertCircle, Inbox, RefreshCw } from "lucide-react-native";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";

export function LoadingStateView({ message = "Loading..." }) {
  return (
    <View style={styles.box}>
      <ActivityIndicator size="large" color={COLORS.primary} />
      <Text style={styles.message}>{message}</Text>
    </View>
  );
}

export function EmptyStateView({ title = "Nothing found", description = "", actionLabel = "", onAction = null }) {
  return (
    <View style={styles.dashedBox}>
      <View style={styles.iconCircle}>
        <Inbox size={22} color={COLORS.secondaryAccent} />
      </View>
      <Text style={styles.title}>{title}</Text>
      {description ? <Text style={styles.message}>{description}</Text> : null}
      {actionLabel && onAction ? (
        <TouchableOpacity style={[commonStyles.primaryButton, { marginTop: 10 }]} onPress={onAction}>
          <Text style={commonStyles.primaryButtonText}>{actionLabel}</Text>
        </TouchableOpacity>
      ) : null}
    </View>
  );
}

export function ErrorStateView({ message = "Unable to connect.", onRetry = null }) {
  return (
    <View style={styles.errorBox}>
      <AlertCircle size={24} color={COLORS.pink} />
      <Text style={styles.errorTitle}>Request Error</Text>
      <Text style={styles.message}>{message}</Text>
      {onRetry ? (
        <TouchableOpacity style={[commonStyles.outlineButton, { marginTop: 8 }]} onPress={onRetry}>
          <RefreshCw size={15} color={COLORS.textPrimary} />
          <Text style={commonStyles.outlineButtonText}>Retry</Text>
        </TouchableOpacity>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  box: {
    backgroundColor: COLORS.card,
    borderRadius: 16,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 28,
    alignItems: "center",
    justifyContent: "center",
    gap: 12,
  },
  dashedBox: {
    backgroundColor: COLORS.card,
    borderRadius: 16,
    borderWidth: 1,
    borderStyle: "dashed",
    borderColor: COLORS.border,
    padding: 24,
    alignItems: "center",
    gap: 8,
  },
  errorBox: {
    backgroundColor: "rgba(236, 72, 153, 0.10)",
    borderRadius: 16,
    borderWidth: 1,
    borderColor: "rgba(236, 72, 153, 0.45)",
    padding: 20,
    alignItems: "center",
    gap: 8,
  },
  iconCircle: {
    width: 48,
    height: 48,
    borderRadius: 14,
    backgroundColor: COLORS.secondary,
    borderWidth: 1,
    borderColor: "rgba(139, 92, 246, 0.4)",
    alignItems: "center",
    justifyContent: "center",
  },
  title: {
    color: COLORS.textPrimary,
    fontSize: 15,
    fontWeight: "700",
    textAlign: "center",
  },
  errorTitle: {
    color: COLORS.pink,
    fontSize: 15,
    fontWeight: "700",
  },
  message: {
    color: COLORS.textSecondary,
    fontSize: 12.5,
    lineHeight: 18,
    textAlign: "center",
  },
});
