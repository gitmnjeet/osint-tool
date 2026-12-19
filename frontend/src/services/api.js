import { API_BASE_URL } from "../utils/env";

export async function apiRequest(endpoint, options = {}) {
  const normalizedPath = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
  const url = `${API_BASE_URL}${normalizedPath}`;

  const response = await fetch(url, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...options.headers,
    },
    ...options,
  });

  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await response.json() : null;

  if (!response.ok) {
    let message = data?.error?.message || `Request failed with status ${response.status}`;
    const firstValidationErr = data?.error?.details?.errors?.[0];
    if (firstValidationErr?.msg) {
      message = firstValidationErr.msg;
    }
    const error = new Error(message);
    error.status = response.status;
    error.code = data?.error?.code;
    error.payload = data;
    throw error;
  }

  return data;
}
