import { apiClient } from "../api/client";

export async function listCorrelations(
  investigationId,
  { page = 1, pageSize = 25, confidence = "ALL", ruleId = "ALL", reviewStatus = "ALL", search = "" } = {}
) {
  const params = { page, page_size: pageSize };
  if (confidence && confidence !== "ALL") params.confidence = confidence;
  if (ruleId && ruleId !== "ALL") params.rule_id = ruleId;
  if (reviewStatus && reviewStatus !== "ALL") params.review_status = reviewStatus;
  if (search && search.trim()) params.search = search.trim();
  const { data } = await apiClient.get(`/investigations/${investigationId}/correlations`, {
    params,
  });
  return data;
}

export async function getCorrelationDetail(investigationId, correlationId) {
  const { data } = await apiClient.get(
    `/investigations/${investigationId}/correlations/${correlationId}`
  );
  return data;
}

export async function listCorrelationWarnings(investigationId) {
  const { data } = await apiClient.get(
    `/investigations/${investigationId}/correlations/warnings`
  );
  return data;
}

export async function reviewCorrelation(
  investigationId,
  correlationId,
  { reviewStatus, reviewNotes }
) {
  const { data } = await apiClient.patch(
    `/investigations/${investigationId}/correlations/${correlationId}/review`,
    {
      review_status: reviewStatus,
      review_notes: reviewNotes || null,
    }
  );
  return data;
}

export async function runCorrelationAnalysis(investigationId) {
  const { data } = await apiClient.post(
    `/investigations/${investigationId}/correlations/run`
  );
  return data;
}
