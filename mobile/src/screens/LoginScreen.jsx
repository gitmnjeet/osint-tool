import React, { useEffect, useState } from "react";
import {
  ActivityIndicator,
  KeyboardAvoidingView,
  Platform,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from "react-native";
import { Eye, EyeOff, Server, Shield, Wifi } from "lucide-react-native";
import { GlassCard } from "../components/GlassCard";
import { ScreenShell } from "../components/ScreenShell";
import { useAuth } from "../hooks/useAuth";
import { checkBackendHealth } from "../services/healthService";
import { COLORS } from "../theme/colors";
import { commonStyles } from "../theme/styles";
import {
  getActiveApiBaseUrl,
  updateActiveApiBaseUrl,
} from "../utils/config";

export function LoginScreen() {
  const { signIn, sessionExpiredMessage, clearSessionMessage } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const [showServerConfig, setShowServerConfig] = useState(false);
  const [serverUrl, setServerUrl] = useState(getActiveApiBaseUrl());
  const [serverStatus, setServerStatus] = useState("");
  const [testingConn, setTestingConn] = useState(false);

  useEffect(() => {
    setServerUrl(getActiveApiBaseUrl());
  }, []);

  const handleLogin = async () => {
    clearSessionMessage();
    if (!email.trim() || !password) {
      setError("Please enter both email and password.");
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await signIn(email, password);
    } catch (err) {
      setError(err?.message || "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveAndTestServer = async () => {
    setTestingConn(true);
    setServerStatus("");
    try {
      const saved = await updateActiveApiBaseUrl(serverUrl);
      setServerUrl(saved);
      const res = await checkBackendHealth();
      setServerStatus(
        `Connected: ${res.api?.service || "TraceSutra API"} · DB: ${res.db?.database || "ok"}`
      );
    } catch (err) {
      setServerStatus(err?.message || "Unable to reach configured backend.");
    } finally {
      setTestingConn(false);
    }
  };

  return (
    <ScreenShell edges={["top", "bottom"]}>
      <KeyboardAvoidingView
        behavior={Platform.OS === "ios" ? "padding" : undefined}
        style={styles.wrap}
      >
        <View style={styles.brandBlock}>
          <View style={styles.logoBadge}>
            <Shield size={32} color={COLORS.secondaryAccent} />
          </View>
          <Text style={commonStyles.headingLg}>TraceSutra Companion</Text>
          <Text style={[commonStyles.mutedText, { textAlign: "center", marginTop: 4 }]}>
            Authorized OSINT Investigation & Evidence Verification Mobile Workspace
          </Text>
        </View>

        {sessionExpiredMessage ? (
          <View style={styles.noticeWarn}>
            <Text style={styles.noticeWarnText}>{sessionExpiredMessage}</Text>
          </View>
        ) : null}

        {error ? (
          <View style={styles.noticeError}>
            <Text style={styles.noticeErrorText}>{error}</Text>
          </View>
        ) : null}

        <GlassCard style={{ gap: 14 }}>
          <View style={{ gap: 6 }}>
            <Text style={styles.label}>Investigator Email</Text>
            <TextInput
              value={email}
              onChangeText={setEmail}
              placeholder="analyst@example.com"
              placeholderTextColor={COLORS.textSecondary}
              autoCapitalize="none"
              keyboardType="email-address"
              autoCorrect={false}
              style={commonStyles.input}
            />
          </View>

          <View style={{ gap: 6 }}>
            <Text style={styles.label}>Password</Text>
            <View style={styles.passwordWrap}>
              <TextInput
                value={password}
                onChangeText={setPassword}
                placeholder="Enter password"
                placeholderTextColor={COLORS.textSecondary}
                secureTextEntry={!showPassword}
                autoCapitalize="none"
                style={[commonStyles.input, styles.passwordInput]}
              />
              <TouchableOpacity
                onPress={() => setShowPassword((v) => !v)}
                accessibilityLabel="Toggle password visibility"
                style={styles.eyeBtn}
              >
                {showPassword ? (
                  <EyeOff size={18} color={COLORS.textSecondary} />
                ) : (
                  <Eye size={18} color={COLORS.textSecondary} />
                )}
              </TouchableOpacity>
            </View>
          </View>

          <TouchableOpacity
            onPress={handleLogin}
            disabled={submitting}
            style={[commonStyles.primaryButton, submitting && { opacity: 0.6 }]}
          >
            {submitting && <ActivityIndicator size="small" color="#FFFFFF" />}
            <Text style={commonStyles.primaryButtonText}>
              {submitting ? "Authenticating..." : "Sign In"}
            </Text>
          </TouchableOpacity>
        </GlassCard>

        {/* Backend Server URL / LAN IP Configuration */}
        <GlassCard style={{ gap: 10 }}>
          <TouchableOpacity
            onPress={() => setShowServerConfig((v) => !v)}
            style={styles.serverHeader}
          >
            <View style={styles.serverTitleRow}>
              <Server size={16} color={COLORS.primary} />
              <Text style={commonStyles.headingSm}>Backend Server Connection</Text>
            </View>
            <Text style={styles.linkText}>
              {showServerConfig ? "Hide" : "Configure"}
            </Text>
          </TouchableOpacity>

          <Text style={commonStyles.monoText} numberOfLines={1}>
            {getActiveApiBaseUrl()}
          </Text>

          {showServerConfig && (
            <View style={{ gap: 10, marginTop: 4 }}>
              <Text style={commonStyles.mutedText}>
                Android Emulator uses http://10.0.2.2:8000/api. Physical Android devices on Wi-Fi must use your host LAN IP (e.g. http://192.168.1.100:8000/api).
              </Text>
              <TextInput
                value={serverUrl}
                onChangeText={setServerUrl}
                placeholder="http://192.168.1.100:8000/api"
                placeholderTextColor={COLORS.textSecondary}
                autoCapitalize="none"
                autoCorrect={false}
                style={commonStyles.input}
              />
              <TouchableOpacity
                onPress={handleSaveAndTestServer}
                disabled={testingConn}
                style={commonStyles.outlineButton}
              >
                <Wifi size={15} color={COLORS.secondaryAccent} />
                <Text style={commonStyles.outlineButtonText}>
                  {testingConn ? "Testing Connection..." : "Save & Test Backend"}
                </Text>
              </TouchableOpacity>
              {serverStatus ? (
                <Text style={[commonStyles.mutedText, { color: "#C4B5FD" }]}>
                  {serverStatus}
                </Text>
              ) : null}
            </View>
          )}
        </GlassCard>

        <Text style={[commonStyles.mutedText, { textAlign: "center" }]}>
          Access tokens are protected inside Android Keystore-backed Expo SecureStore. Passwords are never stored locally.
        </Text>
      </KeyboardAvoidingView>
    </ScreenShell>
  );
}

const styles = StyleSheet.create({
  wrap: {
    gap: 16,
    paddingTop: 18,
  },
  brandBlock: {
    alignItems: "center",
    marginBottom: 8,
  },
  logoBadge: {
    width: 68,
    height: 68,
    borderRadius: 20,
    backgroundColor: COLORS.secondary,
    borderWidth: 1,
    borderColor: "rgba(139, 92, 246, 0.55)",
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 14,
  },
  label: {
    color: COLORS.textSecondary,
    fontSize: 12,
    fontWeight: "600",
  },
  passwordWrap: {
    position: "relative",
    justifyContent: "center",
  },
  passwordInput: {
    paddingRight: 44,
  },
  eyeBtn: {
    position: "absolute",
    right: 12,
    height: 44,
    justifyContent: "center",
    paddingHorizontal: 4,
  },
  noticeWarn: {
    backgroundColor: "rgba(245, 158, 11, 0.14)",
    borderColor: "rgba(245, 185, 66, 0.45)",
    borderWidth: 1,
    borderRadius: 12,
    padding: 12,
  },
  noticeWarnText: {
    color: COLORS.yellow,
    fontSize: 12,
    fontWeight: "600",
  },
  noticeError: {
    backgroundColor: "rgba(236, 72, 153, 0.14)",
    borderColor: "rgba(236, 72, 153, 0.45)",
    borderWidth: 1,
    borderRadius: 12,
    padding: 12,
  },
  noticeErrorText: {
    color: COLORS.pink,
    fontSize: 12,
    fontWeight: "600",
  },
  serverHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  serverTitleRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  linkText: {
    color: COLORS.secondaryAccent,
    fontSize: 12,
    fontWeight: "700",
  },
});
