import { apiRequest } from "./api";

export function getDashboardOverview({ days = 7 } = {}) {
  const params = new URLSearchParams();
  params.set("days", String(days));
  return apiRequest(`/dashboard/overview?${params.toString()}`);
}
