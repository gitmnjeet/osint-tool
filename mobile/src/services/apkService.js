import { apiClient } from "../api/client";

export async function uploadAndAnalyzeApk(investigationId, fileAsset, onProgress) {
  const formData = new FormData();
  formData.append("file", {
    uri: fileAsset.uri,
    name: fileAsset.name || "sample.apk",
    type: fileAsset.mimeType || "application/vnd.android.package-archive",
  });

  const { data } = await apiClient.post(
    `/investigations/${investigationId}/apk-analysis`,
    formData,
    {
      timeout: 60000,
      onUploadProgress: (progressEvent) => {
        if (typeof onProgress === "function" && progressEvent.total) {
          const pct = Math.min(
            100,
            Math.round((progressEvent.loaded * 100) / progressEvent.total)
          );
          onProgress(pct);
        }
      },
    }
  );
  return data;
}

export async function listApkAnalyses(investigationId, { page = 1, pageSize = 20 } = {}) {
  const { data } = await apiClient.get(`/investigations/${investigationId}/apk-analysis`, {
    params: { page, page_size: pageSize },
  });
  return data;
}

export async function getApkAnalysisDetail(investigationId, analysisId) {
  const { data } = await apiClient.get(
    `/investigations/${investigationId}/apk-analysis/${analysisId}`
  );
  return data;
}

export async function saveApkEvidence(
  investigationId,
  analysisId,
  { target, indicatorId = null }
) {
  const payload =
    target === "METADATA"
      ? { target: "METADATA" }
      : { target: "INDICATOR", indicator_id: indicatorId };
  const { data } = await apiClient.post(
    `/investigations/${investigationId}/apk-analysis/${analysisId}/evidence`,
    payload
  );
  return data;
}
