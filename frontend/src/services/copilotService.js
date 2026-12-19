import { apiRequest } from "./api";

export function getCopilotStatus(investigationId) {
  return apiRequest(`/investigations/${investigationId}/copilot/status`);
}

export function getCopilotHistory(investigationId, limit = 50) {
  return apiRequest(`/investigations/${investigationId}/copilot/history?limit=${limit}`);
}

export function sendCopilotMessage(investigationId, question) {
  return apiRequest(`/investigations/${investigationId}/copilot/chat`, {
    method: "POST",
    body: JSON.stringify({ question }),
  });
}

export function requestCopilotSummary(investigationId, focus = "") {
  return apiRequest(`/investigations/${investigationId}/copilot/summary`, {
    method: "POST",
    body: JSON.stringify({ focus: focus || null }),
  });
}
