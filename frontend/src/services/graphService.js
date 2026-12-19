import { API_BASE_URL } from "../utils/env";
import { apiRequest } from "./api";

function buildGraphQueryParams({
  confidence = "ALL",
  edgeType = "ALL",
  indicatorType = "ALL",
  reviewStatus = "ALL",
  warningSeverity = "ALL",
  search = "",
  includeWarnings = true,
  page = 1,
  pageSize = 200,
  includePagination = true,
} = {}) {
  const params = new URLSearchParams();
  if (includePagination) {
    params.set("page", String(page));
    params.set("page_size", String(pageSize));
  }
  params.set("include_warnings", String(Boolean(includeWarnings)));

  if (confidence && confidence !== "ALL") params.set("confidence", confidence);
  if (edgeType && edgeType !== "ALL") params.set("edge_type", edgeType);
  if (indicatorType && indicatorType !== "ALL") params.set("indicator_type", indicatorType);
  if (reviewStatus && reviewStatus !== "ALL") params.set("review_status", reviewStatus);
  if (warningSeverity && warningSeverity !== "ALL") {
    params.set("warning_severity", warningSeverity);
  }
  if (search && search.trim()) params.set("search", search.trim());
  return params;
}

export function getInvestigationGraph(investigationId, filters = {}) {
  const params = buildGraphQueryParams(filters);
  return apiRequest(`/investigations/${investigationId}/graph?${params.toString()}`);
}

export async function downloadInvestigationGraphML(investigationId, filters = {}) {
  const params = buildGraphQueryParams({ ...filters, includePagination: false });
  const url = `${API_BASE_URL}/investigations/${investigationId}/graph/export/graphml?${params.toString()}`;
  const response = await fetch(url, { credentials: "include" });

  if (!response.ok) {
    let message = `GraphML export failed with status ${response.status}`;
    try {
      const data = await response.json();
      if (data?.error?.message) message = data.error.message;
    } catch {
      // ignore non-JSON errors
    }
    throw new Error(message);
  }

  const blob = await response.blob();
  const disposition = response.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="([^"]+)"/i);
  const filename = match ? match[1] : `tracesutra-case-${investigationId}-graph.graphml`;

  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}
