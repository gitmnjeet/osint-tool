import { apiRequest } from "./api";

export function listInvestigations({ search = "", status = "", includeArchived = true } = {}) {
  const params = new URLSearchParams();
  if (search.trim()) params.set("search", search.trim());
  if (status && status !== "ALL") params.set("status", status);
  params.set("include_archived", String(includeArchived));
  const query = params.toString();
  return apiRequest(`/investigations${query ? `?${query}` : ""}`);
}

export function getInvestigation(id) {
  return apiRequest(`/investigations/${id}`);
}

export function createInvestigation(payload) {
  return apiRequest("/investigations", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function updateInvestigation(id, payload) {
  return apiRequest(`/investigations/${id}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export function archiveInvestigation(id) {
  return apiRequest(`/investigations/${id}`, {
    method: "DELETE",
  });
}

export function listAvailableUsersForInvestigation(id) {
  return apiRequest(`/investigations/${id}/available-users`);
}

export function addInvestigationMember(id, payload) {
  return apiRequest(`/investigations/${id}/members`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function removeInvestigationMember(id, userId) {
  return apiRequest(`/investigations/${id}/members/${userId}`, {
    method: "DELETE",
  });
}
