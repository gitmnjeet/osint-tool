import { apiRequest } from "./api";

export function fetchApiHealth() {
  return apiRequest("/health");
}

export function fetchDatabaseHealth() {
  return apiRequest("/health/db");
}
