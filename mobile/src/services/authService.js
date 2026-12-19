import { apiClient } from "../api/client";

export async function loginRequest(email, password) {
  const { data } = await apiClient.post(
    "/auth/login",
    { email: email.trim(), password },
    { skipUnauthorizedHandler: true }
  );
  return data;
}

export async function logoutRequest() {
  try {
    await apiClient.post("/auth/logout", {}, { skipUnauthorizedHandler: true });
  } catch {
    // Clearing local SecureStore token still finishes logout cleanly
  }
}

export async function fetchCurrentUser() {
  const { data } = await apiClient.get("/auth/me", {
    skipUnauthorizedHandler: true,
  });
  return data;
}
