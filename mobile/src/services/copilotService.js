import { apiClient } from "../api/client";

export async function getCopilotStatus(investigationId) {
  const { data } = await apiClient.get(
    `/investigations/${investigationId}/copilot/status`
  );
  return data;
}

export async function getCopilotHistory(investigationId, limit = 50) {
  const { data } = await apiClient.get(
    `/investigations/${investigationId}/copilot/history`,
    { params: { limit } }
  );
  return data;
}

export async function sendCopilotMessage(investigationId, question) {
  const { data } = await apiClient.post(
    `/investigations/${investigationId}/copilot/chat`,
    { question },
    { timeout: 30000 }
  );
  return data;
}

export async function requestCopilotSummary(investigationId, focus = "") {
  const { data } = await apiClient.post(
    `/investigations/${investigationId}/copilot/summary`,
    { focus: focus || null },
    { timeout: 30000 }
  );
  return data;
}
