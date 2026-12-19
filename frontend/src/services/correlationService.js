import { apiRequest } from "./api";

export function runInvestigationCorrelation(investigationId, evidenceIds = null) {
  const payload = evidenceIds ? { evidence_ids: evidenceIds } : {};
  return apiRequest(`/investigations/${investigationId}/correlations/run`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function reEvaluateInvestigationConfidence(investigationId) {
  return apiRequest(`/investigations/${investigationId}/correlations/re-evaluate`, {
    method: "POST",
  });
}

export function listInvestigationCorrelations(
  investigationId,
  {
    page = 1,
    pageSize = 15,
    confidence = "",
    confidenceLabel = "",
    freshnessStatus = "",
    conflictStatus = "",
    ruleId = "",
    reviewStatus = "",
    search = "",
  } = {}
) {
  const params = new URLSearchParams();
  params.set("page", String(page));
  params.set("page_size", String(pageSize));
  if (confidence && confidence !== "ALL") params.set("confidence", confidence);
  if (confidenceLabel && confidenceLabel !== "ALL") {
    params.set("confidence_label", confidenceLabel);
  }
  if (freshnessStatus && freshnessStatus !== "ALL") {
    params.set("freshness_status", freshnessStatus);
  }
  if (conflictStatus && conflictStatus !== "ALL") {
    params.set("conflict_status", conflictStatus);
  }
  if (ruleId && ruleId !== "ALL") params.set("rule_id", ruleId);
  if (reviewStatus && reviewStatus !== "ALL") params.set("review_status", reviewStatus);
  if (search.trim()) params.set("search", search.trim());

  return apiRequest(`/investigations/${investigationId}/correlations?${params.toString()}`);
}

export function getCorrelationDetail(investigationId, correlationId) {
  return apiRequest(`/investigations/${investigationId}/correlations/${correlationId}`);
}

export function getSourceReliabilityPolicy(investigationId) {
  return apiRequest(`/investigations/${investigationId}/correlations/source-reliability`);
}

export function getCorrelationConflicts(investigationId, correlationId) {
  return apiRequest(
    `/investigations/${investigationId}/correlations/${correlationId}/conflicts`
  );
}

export function getCorrelationReviewHistory(investigationId, correlationId) {
  return apiRequest(
    `/investigations/${investigationId}/correlations/${correlationId}/review-history`
  );
}

export function listCorrelationWarnings(
  investigationId,
  { severity = "", warningType = "" } = {}
) {
  const params = new URLSearchParams();
  if (severity && severity !== "ALL") params.set("severity", severity);
  if (warningType && warningType !== "ALL") params.set("warning_type", warningType);
  const query = params.toString();
  return apiRequest(
    `/investigations/${investigationId}/correlations/warnings${query ? `?${query}` : ""}`
  );
}

export function reviewCorrelationRelationship(
  investigationId,
  correlationId,
  { reviewStatus, reviewNotes }
) {
  return apiRequest(
    `/investigations/${investigationId}/correlations/${correlationId}/review`,
    {
      method: "PATCH",
      body: JSON.stringify({
        review_status: reviewStatus,
        review_notes: reviewNotes || null,
      }),
    }
  );
}
