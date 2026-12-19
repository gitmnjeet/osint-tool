import { apiClient } from "../api/client";

export async function fetchOsintSources() {
  const { data } = await apiClient.get("/osint/sources");
  return data;
}

export async function runOsintLookup({
  investigationId = null,
  identifierValue,
  identifierType = null,
  selectedSources = null,
}) {
  const payload = {
    identifier_value: identifierValue.trim(),
    save_to_investigation: Boolean(investigationId),
  };
  if (investigationId) payload.investigation_id = Number(investigationId);
  if (identifierType && identifierType !== "AUTO") payload.identifier_type = identifierType;
  if (selectedSources && selectedSources.length > 0) payload.sources = selectedSources;

  const { data } = await apiClient.post("/osint/lookup", payload, { timeout: 30000 });
  return data;
}
