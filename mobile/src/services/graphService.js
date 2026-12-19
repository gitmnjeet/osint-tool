import { apiClient } from "../api/client";

export async function getInvestigationGraph(
  investigationId,
  {
    confidence = "ALL",
    edgeType = "ALL",
    indicatorType = "ALL",
    reviewStatus = "ALL",
    warningSeverity = "ALL",
    search = "",
    page = 1,
    pageSize = 100,
  } = {}
) {
  const params = { page, page_size: pageSize, include_warnings: true };
  if (confidence && confidence !== "ALL") params.confidence = confidence;
  if (edgeType && edgeType !== "ALL") params.edge_type = edgeType;
  if (indicatorType && indicatorType !== "ALL") params.indicator_type = indicatorType;
  if (reviewStatus && reviewStatus !== "ALL") params.review_status = reviewStatus;
  if (warningSeverity && warningSeverity !== "ALL") {
    params.warning_severity = warningSeverity;
  }
  if (search && search.trim()) params.search = search.trim();

  const { data } = await apiClient.get(`/investigations/${investigationId}/graph`, {
    params,
  });
  return data;
}
