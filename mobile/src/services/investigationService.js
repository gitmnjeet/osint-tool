import { apiClient } from "../api/client";

export async function listInvestigations({
  search = "",
  status = "ALL",
  includeArchived = false,
  page = 1,
  pageSize = 30,
} = {}) {
  const params = {
    page,
    page_size: pageSize,
    include_archived: includeArchived,
  };
  if (search && search.trim()) params.search = search.trim();
  if (status && status !== "ALL") params.status = status;
  const { data } = await apiClient.get("/investigations", { params });
  return data;
}

export async function getInvestigationDetail(investigationId) {
  const { data } = await apiClient.get(`/investigations/${investigationId}`);
  return data;
}

export async function createInvestigation(payload) {
  const { data } = await apiClient.post("/investigations", payload);
  return data;
}

export async function listInvestigationIdentifiers(investigationId) {
  const { data } = await apiClient.get(`/investigations/${investigationId}/identifiers`);
  return data;
}
