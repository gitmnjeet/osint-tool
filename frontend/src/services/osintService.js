import { apiRequest } from "./api";

export function fetchOsintSources() {
  return apiRequest("/osint/sources");
}

export function runOsintLookup({
  value,
  identifierType = null,
  sources = null,
  investigationId = null,
  saveToInvestigation = false,
  forceRefresh = false,
}) {
  const payload = {
    value,
    save_to_investigation: saveToInvestigation,
    force_refresh: forceRefresh,
  };
  if (identifierType && identifierType !== "AUTO") {
    payload.identifier_type = identifierType;
  }
  if (sources && sources.length > 0) {
    payload.sources = sources;
  }
  if (investigationId) {
    payload.investigation_id = Number(investigationId);
  }

  return apiRequest("/osint/lookup", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function fetchOsintLookupById(lookupId) {
  return apiRequest(`/osint/lookup/${lookupId}`);
}

export function listInvestigationOsintLookups(investigationId) {
  return apiRequest(`/investigations/${investigationId}/osint-lookups`);
}

export function getOsintRawResponse(resultId) {
  return apiRequest(`/osint/results/${resultId}/raw-response`);
}
