import React from "react";
import { RefreshControl, ScrollView, StyleSheet, View } from "react-native";
import { LinearGradient } from "expo-linear-gradient";
import { SafeAreaView } from "react-native-safe-area-context";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";

export function ScreenShell({
  children,
  scroll = true,
  refreshing = false,
  onRefresh = null,
  contentStyle = null,
  edges = ["bottom"],
}) {
  return (
    <SafeAreaView style={commonStyles.safeArea} edges={edges}>
      <LinearGradient
        colors={["rgba(139, 92, 246, 0.14)", "rgba(8, 7, 12, 0.0)"]}
        style={styles.topGlow}
        pointerEvents="none"
      />
      {scroll ? (
        <ScrollView
          style={commonStyles.container}
          contentContainerStyle={[commonStyles.scrollContent, contentStyle]}
          keyboardShouldPersistTaps="handled"
          refreshControl={
            onRefresh ? (
              <RefreshControl
                refreshing={refreshing}
                onRefresh={onRefresh}
                tintColor={COLORS.primary}
                colors={[COLORS.primary, COLORS.magenta]}
                progressBackgroundColor={COLORS.card}
              />
            ) : undefined
          }
        >
          {children}
        </ScrollView>
      ) : (
        <View style={[commonStyles.container, contentStyle]}>{children}</View>
      )}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  topGlow: {
    position: "absolute",
    top: 0,
    left: 0,
    right: 0,
    height: 180,
  },
});
