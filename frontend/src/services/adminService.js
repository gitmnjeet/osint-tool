import { apiRequest } from "./api";

export function listUsers() {
  return apiRequest("/users");
}

export function updateUserRole(userId, role) {
  return apiRequest(`/users/${userId}/role`, {
    method: "PATCH",
    body: JSON.stringify({ role }),
  });
}

export function updateUserStatus(userId, is_active) {
  return apiRequest(`/users/${userId}/status`, {
    method: "PATCH",
    body: JSON.stringify({ is_active }),
  });
}

export function listAuditLogs(limit = 30) {
  return apiRequest(`/audit-logs?limit=${limit}`);
}
