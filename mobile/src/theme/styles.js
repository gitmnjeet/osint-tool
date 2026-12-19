import { StyleSheet } from "react-native";
import { COLORS } from "./colors";

export const commonStyles = StyleSheet.create({
  safeArea: {
    flex: 1,
    backgroundColor: COLORS.bg,
  },
  container: {
    flex: 1,
    backgroundColor: COLORS.bg,
  },
  scrollContent: {
    paddingHorizontal: 16,
    paddingTop: 12,
    paddingBottom: 32,
    gap: 14,
  },
  card: {
    backgroundColor: COLORS.card,
    borderRadius: 16,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 16,
  },
  secondaryCard: {
    backgroundColor: COLORS.secondary,
    borderRadius: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 14,
  },
  headingLg: {
    color: COLORS.textPrimary,
    fontSize: 22,
    fontWeight: "700",
    letterSpacing: -0.3,
  },
  headingMd: {
    color: COLORS.textPrimary,
    fontSize: 16,
    fontWeight: "700",
  },
  headingSm: {
    color: COLORS.textPrimary,
    fontSize: 14,
    fontWeight: "600",
  },
  bodyText: {
    color: COLORS.textPrimary,
    fontSize: 13,
    lineHeight: 19,
  },
  mutedText: {
    color: COLORS.textSecondary,
    fontSize: 12,
    lineHeight: 17,
  },
  monoText: {
    fontFamily: "monospace",
    color: "#C4B5FD",
    fontSize: 12,
  },
  input: {
    backgroundColor: COLORS.bg,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 11,
    color: COLORS.textPrimary,
    fontSize: 14,
    minHeight: 46,
  },
  primaryButton: {
    backgroundColor: COLORS.primary,
    borderRadius: 12,
    minHeight: 46,
    paddingHorizontal: 16,
    paddingVertical: 12,
    alignItems: "center",
    justifyContent: "center",
    flexDirection: "row",
    gap: 8,
  },
  primaryButtonText: {
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "700",
  },
  outlineButton: {
    backgroundColor: COLORS.secondary,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 12,
    minHeight: 44,
    paddingHorizontal: 14,
    paddingVertical: 10,
    alignItems: "center",
    justifyContent: "center",
    flexDirection: "row",
    gap: 8,
  },
  outlineButtonText: {
    color: COLORS.textPrimary,
    fontSize: 13,
    fontWeight: "600",
  },
});
