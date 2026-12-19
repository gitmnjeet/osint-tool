import { apiClient } from "../api/client";

export async function listEvidence(
  investigationId,
  { page = 1, pageSize = 25, search = "", sourceName = "ALL", evidenceType = "ALL" } = {}
) {
  const params = { page, page_size: pageSize };
  if (search && search.trim()) params.search = search.trim();
  if (sourceName && sourceName !== "ALL") params.source_name = sourceName;
  if (evidenceType && evidenceType !== "ALL") params.evidence_type = evidenceType;
  const { data } = await apiClient.get(`/investigations/${investigationId}/evidence`, {
    params,
  });
  return data;
}

export async function getEvidenceDetail(investigationId, evidenceId) {
  const { data } = await apiClient.get(
    `/investigations/${investigationId}/evidence/${evidenceId}`
  );
  return data;
}

export async function verifyEvidenceIntegrity(investigationId) {
  const { data } = await apiClient.post(`/investigations/${investigationId}/evidence/verify`);
  return data;
}

export async function getVerificationHistory(investigationId) {
  const { data } = await apiClient.get(
    `/investigations/${investigationId}/evidence/verification-history`
  );
  return data;
}

export async function createEvidenceFromOsint(investigationId, osintResultId) {
  const { data } = await apiClient.post(`/investigations/${investigationId}/evidence`, {
    osint_result_id: osintResultId,
  });
  return data;
}
