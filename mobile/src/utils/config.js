import Constants from "expo-constants";
import { Platform } from "react-native";
import { getPreferredApiUrl, savePreferredApiUrl } from "./storage";

// Never hardcode localhost/127.0.0.1 for Android devices:
// - Android Emulator reaches host loopback via 10.0.2.2
// - Physical devices must use the host machine's LAN IPv4 (e.g. http://192.168.1.100:8000/api)
export const EMULATOR_DEFAULT_API_URL = "http://10.0.2.2:8000/api";

let activeApiBaseUrl = resolveEnvApiUrl();

function resolveEnvApiUrl() {
  const fromEnv =
    process.env.EXPO_PUBLIC_API_BASE_URL ||
    Constants.expoConfig?.extra?.defaultEmulatorApiUrl ||
    EMULATOR_DEFAULT_API_URL;
  return normalizeApiBaseUrl(fromEnv);
}

export function normalizeApiBaseUrl(rawUrl) {
  const trimmed = String(rawUrl || "").trim().replace(/\/+$/, "");
  if (!trimmed) return EMULATOR_DEFAULT_API_URL;
  if (!/^https?:\/\//i.test(trimmed)) {
    return `http://${trimmed}${trimmed.endsWith("/api") ? "" : "/api"}`;
  }
  return trimmed.endsWith("/api") ? trimmed : `${trimmed}/api`;
}

export function isLocalhostAddress(url) {
  return /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(String(url || ""));
}

export function validateMobileBackendUrl(rawUrl) {
  const normalized = normalizeApiBaseUrl(rawUrl);
  if (Platform.OS === "android" && isLocalhostAddress(normalized)) {
    return {
      ok: false,
      normalized,
      message:
        "localhost/127.0.0.1 points to the Android device itself. Use 10.0.2.2:8000 for Emulator or your PC's LAN IP (e.g. 192.168.1.100:8000) for physical devices.",
    };
  }
  if (!/^https?:\/\/[^/]+\/api$/i.test(normalized)) {
    return {
      ok: false,
      normalized,
      message: "Enter a valid http(s)://host:port/api backend address.",
    };
  }
  return { ok: true, normalized, message: "" };
}

export async function initializeApiBaseUrl() {
  const stored = await getPreferredApiUrl();
  if (stored) {
    activeApiBaseUrl = normalizeApiBaseUrl(stored);
  } else {
    activeApiBaseUrl = resolveEnvApiUrl();
  }
  return activeApiBaseUrl;
}

export function getActiveApiBaseUrl() {
  return activeApiBaseUrl;
}

export async function updateActiveApiBaseUrl(nextUrl) {
  const check = validateMobileBackendUrl(nextUrl);
  if (!check.ok) {
    throw new Error(check.message);
  }
  activeApiBaseUrl = check.normalized;
  await savePreferredApiUrl(check.normalized);
  return activeApiBaseUrl;
}

export function getAppVersion() {
  return Constants.expoConfig?.version || "1.0.0";
}
