import { apiRequest } from "./api";

export function fetchSupportedIdentifierTypes() {
  return apiRequest("/identifiers/supported-types");
}

export function detectIdentifierType(value) {
  return apiRequest("/identifiers/detect", {
    method: "POST",
    body: JSON.stringify({ value }),
  });
}

export function validateIdentifier({
  value,
  identifierType = null,
  defaultRegion = null,
  investigationId = null,
  saveToInvestigation = false,
}) {
  const payload = {
    value,
    save_to_investigation: saveToInvestigation,
  };
  if (identifierType) payload.identifier_type = identifierType;
  if (defaultRegion) payload.default_region = defaultRegion;
  if (investigationId) payload.investigation_id = Number(investigationId);

  return apiRequest("/identifiers/validate", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function listInvestigationIdentifiers(investigationId) {
  return apiRequest(`/investigations/${investigationId}/identifiers`);
}

export function removeInvestigationIdentifier(investigationId, identifierId) {
  return apiRequest(`/investigations/${investigationId}/identifiers/${identifierId}`, {
    method: "DELETE",
  });
}
