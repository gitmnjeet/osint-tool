import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Switch, Text, TextInput, TouchableOpacity, View } from "react-native";
import { LogOut, Server, Shield, Wifi } from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import { StatusPill } from "../components/StatusPill";
import { useAuth } from "../hooks/useAuth";
import { checkBackendHealth } from "../services/healthService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";
import {
  getActiveApiBaseUrl,
  getAppVersion,
  updateActiveApiBaseUrl,
} from "../utils/config";
import { getCompactModePref, saveCompactModePref } from "../utils/storage";

export function ProfileSettingsScreen() {
  const { user, signOut } = useAuth();
  const [backendUrl, setBackendUrl] = useState(getActiveApiBaseUrl());
  const [healthStatus, setHealthStatus] = useState("Checking...");
  const [healthTone, setHealthTone] = useState("DEFAULT");
  const [statusMsg, setStatusMsg] = useState("");
  const [compactMode, setCompactMode] = useState(false);

  const probeHealth = useCallback(async () => {
    setHealthStatus("Checking...");
    try {
      const res = await checkBackendHealth();
      setHealthStatus(`ONLINE · DB ${res.db?.database || "ok"}`);
      setHealthTone("SUCCESS");
    } catch (err) {
      setHealthStatus("UNREACHABLE");
      setHealthTone("ERROR");
      setStatusMsg(err?.message || "");
    }
  }, []);

  useEffect(() => {
    probeHealth();
    getCompactModePref().then(setCompactMode);
  }, [probeHealth]);

  const handleUpdateUrl = async () => {
    setStatusMsg("");
    try {
      const next = await updateActiveApiBaseUrl(backendUrl);
      setBackendUrl(next);
      setStatusMsg(`Saved backend endpoint: ${next}`);
      await probeHealth();
    } catch (err) {
      setStatusMsg(err?.message || "Invalid backend URL.");
    }
  };

  const handleToggleCompact = async (val) => {
    setCompactMode(val);
    await saveCompactModePref(val);
  };

  return (
    <ScreenShell>
      {/* Profile Card */}
      <GlassCard highlighted style={{ gap: 8 }}>
        <View style={styles.rowBetween}>
          <View style={styles.rowLeft}>
            <Shield size={20} color={COLORS.secondaryAccent} />
            <Text style={commonStyles.headingLg}>{user?.full_name || "Investigator"}</Text>
          </View>
          <StatusPill label={user?.role || "USER"} tone="ACTIVE" />
        </View>
        <Text style={commonStyles.mutedText}>{user?.email}</Text>
        <Text style={commonStyles.mutedText}>
          Account Status: {user?.is_active ? "Active" : "Inactive"} · App v{getAppVersion()}
        </Text>
      </GlassCard>

      {/* Backend Connection & LAN IP */}
      <GlassCard style={{ gap: 10 }}>
        <View style={styles.rowBetween}>
          <View style={styles.rowLeft}>
            <Server size={16} color={COLORS.primary} />
            <Text style={commonStyles.headingMd}>Backend Connection</Text>
          </View>
          <StatusPill label={healthStatus} tone={healthTone} />
        </View>

        <Text style={commonStyles.mutedText}>
          Emulator: http://10.0.2.2:8000/api · Physical Device: http://&lt;LAN_IP&gt;:8000/api · Production: https://...
        </Text>
        <TextInput
          value={backendUrl}
          onChangeText={setBackendUrl}
          placeholder="http://192.168.1.100:8000/api"
          placeholderTextColor={COLORS.textSecondary}
          autoCapitalize="none"
          autoCorrect={false}
          style={commonStyles.input}
        />
        <TouchableOpacity onPress={handleUpdateUrl} style={commonStyles.outlineButton}>
          <Wifi size={15} color={COLORS.secondaryAccent} />
          <Text style={commonStyles.outlineButtonText}>Save & Verify Backend URL</Text>
        </TouchableOpacity>
        {statusMsg ? <Text style={commonStyles.mutedText}>{statusMsg}</Text> : null}
      </GlassCard>

      {/* Preferences */}
      <GlassCard style={{ gap: 10 }}>
        <Text style={commonStyles.headingMd}>Companion Preferences</Text>
        <View style={styles.rowBetween}>
          <View style={{ flex: 1 }}>
            <Text style={commonStyles.bodyText}>Compact Evidence Cards</Text>
            <Text style={commonStyles.mutedText}>
              Stored in non-sensitive AsyncStorage (never used for tokens).
            </Text>
          </View>
          <Switch
            value={compactMode}
            onValueChange={handleToggleCompact}
            trackColor={{ false: COLORS.border, true: COLORS.primary }}
            thumbColor="#F5F3F7"
          />
        </View>
      </GlassCard>

      <TouchableOpacity
        onPress={signOut}
        style={[
          commonStyles.outlineButton,
          { borderColor: "rgba(236, 72, 153, 0.55)", backgroundColor: "rgba(236, 72, 153, 0.14)" },
        ]}
      >
        <LogOut size={16} color={COLORS.pink} />
        <Text style={[commonStyles.outlineButtonText, { color: COLORS.pink }]}>
          Sign Out & Clear Secure Token
        </Text>
      </TouchableOpacity>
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
  rowLeft: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
});
