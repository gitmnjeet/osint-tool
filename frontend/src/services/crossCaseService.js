import { API_BASE_URL } from "../utils/env";
import { apiRequest } from "./api";

function buildCrossCaseParams({
  page = 1,
  pageSize = 15,
  indicatorType = "ALL",
  confidenceLabel = "ALL",
  investigationId = "",
  reviewStatus = "ALL",
  dateFrom = "",
  dateTo = "",
  search = "",
  includePagination = true,
} = {}) {
  const params = new URLSearchParams();
  if (includePagination) {
    params.set("page", String(page));
    params.set("page_size", String(pageSize));
  }
  if (indicatorType && indicatorType !== "ALL") {
    params.set("indicator_type", indicatorType);
  }
  if (confidenceLabel && confidenceLabel !== "ALL") {
    params.set("confidence_label", confidenceLabel);
  }
  if (investigationId && investigationId !== "ALL") {
    params.set("investigation_id", String(investigationId));
  }
  if (reviewStatus && reviewStatus !== "ALL") {
    params.set("review_status", reviewStatus);
  }
  if (dateFrom) {
    params.set("date_from", new Date(`${dateFrom}T00:00:00Z`).toISOString());
  }
  if (dateTo) {
    params.set("date_to", new Date(`${dateTo}T23:59:59Z`).toISOString());
  }
  if (search && search.trim()) {
    params.set("search", search.trim());
  }
  return params;
}

export function getCrossCaseSummary() {
  return apiRequest("/cross-case/summary");
}

export function listCrossCaseIndicators(filters = {}) {
  const params = buildCrossCaseParams(filters);
  return apiRequest(`/cross-case/indicators?${params.toString()}`);
}

export function getCrossCaseIndicatorDetail(indicatorType, normalizedValue) {
  const params = new URLSearchParams({
    indicator_type: indicatorType,
    normalized_value: normalizedValue,
  });
  return apiRequest(`/cross-case/indicator-detail?${params.toString()}`);
}

export function getCrossCaseGraph(filters = {}) {
  const params = buildCrossCaseParams({ ...filters, includePagination: false });
  return apiRequest(`/cross-case/graph?${params.toString()}`);
}

export async function downloadCrossCaseJson(filters = {}) {
  const params = buildCrossCaseParams({ ...filters, includePagination: false });
  const url = `${API_BASE_URL}/cross-case/export?${params.toString()}`;
  const response = await fetch(url, { credentials: "include" });
  if (!response.ok) {
    let message = `Export failed with status ${response.status}`;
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
  const filename = match ? match[1] : "tracesutra-cross-case-intelligence.json";
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}
