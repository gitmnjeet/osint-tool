import { API_BASE_URL } from "../utils/env";
import { apiRequest } from "./api";

export function createEvidenceFromOsint(
  investigationId,
  osintResultId,
  allowFailedLookup = false
) {
  return apiRequest(`/investigations/${investigationId}/evidence`, {
    method: "POST",
    body: JSON.stringify({
      osint_result_id: osintResultId,
      allow_failed_lookup: Boolean(allowFailedLookup),
    }),
  });
}

export function listEvidence(
  investigationId,
  {
    page = 1,
    pageSize = 20,
    search = "",
    sourceName = "",
    evidenceType = "",
    lookupStatus = "",
    recordCategory = "",
  } = {}
) {
  const params = new URLSearchParams();
  params.set("page", String(page));
  params.set("page_size", String(pageSize));
  if (search.trim()) params.set("search", search.trim());
  if (sourceName && sourceName !== "ALL") params.set("source_name", sourceName);
  if (evidenceType && evidenceType !== "ALL") params.set("evidence_type", evidenceType);
  if (lookupStatus && lookupStatus !== "ALL") params.set("lookup_status", lookupStatus);
  if (recordCategory && recordCategory !== "ALL") {
    params.set("record_category", recordCategory);
  }

  return apiRequest(`/investigations/${investigationId}/evidence?${params.toString()}`);
}

export function getEvidenceDetail(investigationId, evidenceId) {
  return apiRequest(`/investigations/${investigationId}/evidence/${evidenceId}`);
}

export function getEvidenceRawResponse(investigationId, evidenceId) {
  return apiRequest(`/investigations/${investigationId}/evidence/${evidenceId}/raw-response`);
}

export function listEvidenceLookupAttempts(
  investigationId,
  { page = 1, pageSize = 15, lookupStatus = "", sourceName = "", search = "" } = {}
) {
  const params = new URLSearchParams();
  params.set("page", String(page));
  params.set("page_size", String(pageSize));
  if (lookupStatus && lookupStatus !== "ALL") params.set("lookup_status", lookupStatus);
  if (sourceName && sourceName !== "ALL") params.set("source_name", sourceName);
  if (search && search.trim()) params.set("search", search.trim());

  return apiRequest(
    `/investigations/${investigationId}/evidence/lookup-attempts?${params.toString()}`
  );
}

export function verifyEvidenceIntegrity(investigationId) {
  return apiRequest(`/investigations/${investigationId}/evidence/verify`, {
    method: "POST",
  });
}

export function getVerificationHistory(investigationId) {
  return apiRequest(`/investigations/${investigationId}/evidence/verification-history`);
}

export function createEvidenceCheckpoint(
  investigationId,
  { externalReference = "", notes = "" } = {}
) {
  return apiRequest(`/investigations/${investigationId}/evidence/checkpoints`, {
    method: "POST",
    body: JSON.stringify({
      external_reference: externalReference.trim() || null,
      notes: notes.trim() || null,
    }),
  });
}

export function listEvidenceCheckpoints(investigationId, { page = 1, pageSize = 20 } = {}) {
  const params = new URLSearchParams();
  params.set("page", String(page));
  params.set("page_size", String(pageSize));
  return apiRequest(
    `/investigations/${investigationId}/evidence/checkpoints?${params.toString()}`
  );
}

export function acknowledgeEvidenceCheckpoint(
  investigationId,
  checkpointId,
  { externalReference, notes = "" }
) {
  return apiRequest(
    `/investigations/${investigationId}/evidence/checkpoints/${checkpointId}/acknowledge`,
    {
      method: "POST",
      body: JSON.stringify({
        external_reference: externalReference.trim(),
        notes: notes.trim() || null,
      }),
    }
  );
}

export function verifyImportedCheckpoint(investigationId, payload) {
  return apiRequest(`/investigations/${investigationId}/evidence/checkpoints/verify`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function downloadEvidenceCheckpointJson(investigationId, checkpointId) {
  const url = `${API_BASE_URL}/investigations/${investigationId}/evidence/checkpoints/${checkpointId}/export`;
  const response = await fetch(url, { credentials: "include" });
  if (!response.ok) {
    let message = `Checkpoint export failed with status ${response.status}`;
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
  const filename = match ? match[1] : `tracesutra-checkpoint-${checkpointId}.json`;

  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}

export async function downloadEvidenceExport(investigationId, format = "json") {
  const url = `${API_BASE_URL}/investigations/${investigationId}/evidence/export?format=${encodeURIComponent(
    format
  )}`;
  const response = await fetch(url, {
    credentials: "include",
  });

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
  const filename = match ? match[1] : `tracesutra-evidence.${format}`;

  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}
