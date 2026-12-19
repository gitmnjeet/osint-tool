import { apiRequest } from "./api";

export function registerAccount(payload) {
  return apiRequest("/auth/register", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function loginAccount(payload) {
  return apiRequest("/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function logoutAccount() {
  return apiRequest("/auth/logout", {
    method: "POST",
  });
}

export function fetchCurrentUser() {
  return apiRequest("/auth/me");
}
