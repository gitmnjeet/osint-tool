import { API_BASE_URL } from "../utils/env";
import { apiRequest } from "./api";

export function listAllAccessibleReports({ page = 1, pageSize = 20 } = {}) {
  return apiRequest(`/reports?page=${page}&page_size=${pageSize}`);
}

export function listInvestigationReports(investigationId, { page = 1, pageSize = 20 } = {}) {
  return apiRequest(
    `/investigations/${investigationId}/reports?page=${page}&page_size=${pageSize}`
  );
}

export function generateInvestigationReport(
  investigationId,
  { title = null, status = "DRAFT", analystNotes = "" } = {}
) {
  return apiRequest(`/investigations/${investigationId}/reports`, {
    method: "POST",
    body: JSON.stringify({
      title: title || null,
      status,
      analyst_notes: analystNotes || "",
    }),
  });
}

export function getInvestigationReportDetail(investigationId, reportId) {
  return apiRequest(`/investigations/${investigationId}/reports/${reportId}`);
}

export function updateInvestigationReport(
  investigationId,
  reportId,
  { title, status, analystNotes } = {}
) {
  const payload = {};
  if (title !== undefined) payload.title = title;
  if (status !== undefined) payload.status = status;
  if (analystNotes !== undefined) payload.analyst_notes = analystNotes;
  return apiRequest(`/investigations/${investigationId}/reports/${reportId}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export async function downloadInvestigationReportExport(
  investigationId,
  reportId,
  format = "pdf"
) {
  const url = `${API_BASE_URL}/investigations/${investigationId}/reports/${reportId}/export?format=${encodeURIComponent(
    format
  )}`;
  const response = await fetch(url, {
    credentials: "include",
  });

  if (!response.ok) {
    let message = `Report export failed with status ${response.status}`;
    try {
      const data = await response.json();
      if (data?.error?.message) message = data.error.message;
    } catch {
      // ignore parse errors
    }
    throw new Error(message);
  }

  const blob = await response.blob();
  const disposition = response.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="([^"]+)"/i);
  const filename = match ? match[1] : `tracesutra-report-${reportId}.${format}`;

  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}
