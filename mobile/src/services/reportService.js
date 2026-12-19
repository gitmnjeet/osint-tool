import { File, Paths } from "expo-file-system";
import * as Sharing from "expo-sharing";
import { apiClient } from "../api/client";
import { getActiveApiBaseUrl } from "../utils/config";
import { getAccessToken } from "../utils/storage";

export async function listAllAccessibleReports({ page = 1, pageSize = 25 } = {}) {
  const { data } = await apiClient.get("/reports", {
    params: { page, page_size: pageSize },
  });
  return data;
}

export async function listInvestigationReports(
  investigationId,
  { page = 1, pageSize = 25 } = {}
) {
  const { data } = await apiClient.get(`/investigations/${investigationId}/reports`, {
    params: { page, page_size: pageSize },
  });
  return data;
}

export async function getReportDetail(investigationId, reportId) {
  const { data } = await apiClient.get(
    `/investigations/${investigationId}/reports/${reportId}`
  );
  return data;
}

export async function generateReport(
  investigationId,
  { title = null, status = "DRAFT", analystNotes = "" } = {}
) {
  const { data } = await apiClient.post(`/investigations/${investigationId}/reports`, {
    title: title || null,
    status,
    analyst_notes: analystNotes || "",
  });
  return data;
}

export async function updateReport(
  investigationId,
  reportId,
  { title, status, analystNotes } = {}
) {
  const payload = {};
  if (title !== undefined) payload.title = title;
  if (status !== undefined) payload.status = status;
  if (analystNotes !== undefined) payload.analyst_notes = analystNotes;

  const { data } = await apiClient.patch(
    `/investigations/${investigationId}/reports/${reportId}`,
    payload
  );
  return data;
}

export async function exportAndShareReport(investigationId, reportId, format = "pdf") {
  const fmt = String(format || "pdf").toLowerCase();
  const baseUrl = getActiveApiBaseUrl();
  const token = await getAccessToken();
  const url = `${baseUrl}/investigations/${investigationId}/reports/${reportId}/export?format=${encodeURIComponent(
    fmt
  )}`;

  const filename =
    fmt === "csv"
      ? `tracesutra-case-${investigationId}-report-${reportId}-appendix.csv`
      : `tracesutra-case-${investigationId}-report-${reportId}.${fmt}`;

  const destFile = new File(Paths.cache, filename);
  const headers = token ? { Authorization: `Bearer ${token}` } : {};

  const downloaded = await File.downloadFileAsync(url, destFile, {
    headers,
    idempotent: true,
  });

  const mimeMap = {
    pdf: "application/pdf",
    json: "application/json",
    csv: "text/csv",
  };

  if (await Sharing.isAvailableAsync()) {
    await Sharing.shareAsync(downloaded.uri, {
      mimeType: mimeMap[fmt] || "application/octet-stream",
      dialogTitle: `Share TraceSutra ${fmt.toUpperCase()} Report`,
    });
  }

  return downloaded.uri;
}
