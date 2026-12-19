import AsyncStorage from "@react-native-async-storage/async-storage";
import * as SecureStore from "expo-secure-store";

const ACCESS_TOKEN_KEY = "tracesutra_access_token";
const BACKEND_URL_PREF_KEY = "tracesutra_pref_backend_url";
const COMPACT_CARDS_PREF_KEY = "tracesutra_pref_compact_cards";

/**
 * Auth tokens MUST use Expo SecureStore (Android Keystore-backed encrypted storage).
 * Never store credentials or auth tokens in AsyncStorage.
 */
export async function saveAccessToken(token) {
  if (!token) return;
  await SecureStore.setItemAsync(ACCESS_TOKEN_KEY, String(token), {
    keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
  });
}

export async function getAccessToken() {
  try {
    return await SecureStore.getItemAsync(ACCESS_TOKEN_KEY);
  } catch {
    return null;
  }
}

export async function clearAccessToken() {
  try {
    await SecureStore.deleteItemAsync(ACCESS_TOKEN_KEY);
  } catch {
    // ignore cleanup failures on signout
  }
}

/**
 * Non-sensitive UI preferences (never auth tokens or passwords).
 */
export async function savePreferredApiUrl(url) {
  if (!url) {
    await AsyncStorage.removeItem(BACKEND_URL_PREF_KEY);
    return;
  }
  await AsyncStorage.setItem(BACKEND_URL_PREF_KEY, String(url));
}

export async function getPreferredApiUrl() {
  try {
    return await AsyncStorage.getItem(BACKEND_URL_PREF_KEY);
  } catch {
    return null;
  }
}

export async function saveCompactModePref(enabled) {
  await AsyncStorage.setItem(COMPACT_CARDS_PREF_KEY, enabled ? "1" : "0");
}

export async function getCompactModePref() {
  try {
    return (await AsyncStorage.getItem(COMPACT_CARDS_PREF_KEY)) === "1";
  } catch {
    return false;
  }
}
