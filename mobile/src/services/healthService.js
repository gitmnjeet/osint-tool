import { apiClient } from "../api/client";

export async function checkBackendHealth() {
  const [apiRes, dbRes] = await Promise.all([
    apiClient.get("/health", { skipUnauthorizedHandler: true, timeout: 6000 }),
    apiClient.get("/health/db", { skipUnauthorizedHandler: true, timeout: 6000 }),
  ]);
  return {
    api: apiRes.data,
    db: dbRes.data,
  };
}
