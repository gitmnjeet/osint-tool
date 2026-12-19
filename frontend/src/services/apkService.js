import { API_BASE_URL } from "../utils/env";
import { apiRequest } from "./api";

export async function uploadAndAnalyzeApk(investigationId, file) {
  const formData = new FormData();
  formData.append("file", file);

  const url = `${API_BASE_URL}/investigations/${investigationId}/apk-analysis`;
  const response = await fetch(url, {
    method: "POST",
    credentials: "include",
    body: formData,
  });

  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await response.json() : null;

  if (!response.ok) {
    const message = data?.error?.message || `APK upload failed with status ${response.status}`;
    const err = new Error(message);
    err.status = response.status;
    err.code = data?.error?.code;
    throw err;
  }

  return data;
}

export function listApkAnalyses(investigationId, { page = 1, pageSize = 20 } = {}) {
  return apiRequest(
    `/investigations/${investigationId}/apk-analysis?page=${page}&page_size=${pageSize}`
  );
}

export function getApkAnalysisDetail(investigationId, analysisId) {
  return apiRequest(`/investigations/${investigationId}/apk-analysis/${analysisId}`);
}

export function listApkIndicators(
  investigationId,
  analysisId,
  { indicatorType = "ALL", search = "" } = {}
) {
  const params = new URLSearchParams();
  if (indicatorType && indicatorType !== "ALL") {
    params.set("indicator_type", indicatorType);
  }
  if (search && search.trim()) {
    params.set("search", search.trim());
  }
  const qs = params.toString();
  return apiRequest(
    `/investigations/${investigationId}/apk-analysis/${analysisId}/indicators${qs ? `?${qs}` : ""}`
  );
}

export function saveApkEvidence(investigationId, analysisId, { target, indicatorId = null }) {
  const body =
    target === "METADATA"
      ? { target: "METADATA" }
      : { target: "INDICATOR", indicator_id: indicatorId };

  return apiRequest(`/investigations/${investigationId}/apk-analysis/${analysisId}/evidence`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}
