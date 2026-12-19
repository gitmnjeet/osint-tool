import { apiRequest } from "./api";

export function getInvestigationTimeline(investigationId, filters = {}) {
  const params = new URLSearchParams();
  if (filters.page) params.set("page", String(filters.page));
  if (filters.pageSize) params.set("page_size", String(filters.pageSize));
  if (filters.category && filters.category !== "ALL") {
    params.set("category", filters.category);
  }
  if (filters.eventType && filters.eventType !== "ALL") {
    params.set("event_type", filters.eventType);
  }
  if (filters.actorId && filters.actorId !== "ALL") {
    params.set("actor_id", String(filters.actorId));
  }
  if (filters.startDate) {
    params.set("start_date", new Date(`${filters.startDate}T00:00:00Z`).toISOString());
  }
  if (filters.endDate) {
    params.set("end_date", new Date(`${filters.endDate}T23:59:59Z`).toISOString());
  }
  if (filters.sortOrder) {
    params.set("sort_order", filters.sortOrder);
  }
  const qs = params.toString();
  return apiRequest(`/investigations/${investigationId}/timeline${qs ? `?${qs}` : ""}`);
}

export function getTimelineEventDetail(investigationId, eventId) {
  return apiRequest(`/investigations/${investigationId}/timeline/${encodeURIComponent(eventId)}`);
}
