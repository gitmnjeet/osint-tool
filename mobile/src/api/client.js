import axios from "axios";
import { getActiveApiBaseUrl } from "../utils/config";
import { clearAccessToken, getAccessToken } from "../utils/storage";

let unauthorizedHandler = null;

export function registerUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

export const apiClient = axios.create({
  timeout: 15000,
  headers: {
    Accept: "application/json",
    "Content-Type": "application/json",
  },
});

// Request interceptor: set dynamic LAN/Emulator baseURL and attach Bearer token from SecureStore
apiClient.interceptors.request.use(
  async (config) => {
    config.baseURL = getActiveApiBaseUrl();
    const token = await getAccessToken();
    if (token) {
      config.headers = config.headers || {};
      config.headers.Authorization = `Bearer ${token}`;
    }
    // Let axios/React Native set multipart boundary cleanly when sending FormData
    if (typeof FormData !== "undefined" && config.data instanceof FormData) {
      if (config.headers) {
        delete config.headers["Content-Type"];
      }
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor: safe single retry for idempotent GET network timeouts + clean 401 expiry handling
apiClient.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalConfig = error?.config || {};

    // Safe retry once only for idempotent GET on network/timeout failure
    const isTransient =
      !error.response &&
      (error.code === "ECONNABORTED" ||
        error.code === "ERR_NETWORK" ||
        String(error.message || "").toLowerCase().includes("network"));

    if (
      isTransient &&
      String(originalConfig.method || "").toLowerCase() === "get" &&
      !originalConfig.__retriedOnce
    ) {
      originalConfig.__retriedOnce = true;
      return apiClient.request(originalConfig);
    }

    const status = error?.response?.status;
    if (status === 401 && !originalConfig.skipUnauthorizedHandler) {
      await clearAccessToken();
      if (typeof unauthorizedHandler === "function") {
        unauthorizedHandler();
      }
    }

    const backendPayload = error?.response?.data;
    let message =
      backendPayload?.error?.message ||
      backendPayload?.detail ||
      error?.message ||
      "Unable to reach TraceSutra backend.";

    if (!error?.response) {
      message =
        "Backend unreachable. Check server status and Android LAN IP / 10.0.2.2 settings.";
    }

    const normalizedErr = new Error(message);
    normalizedErr.status = status || 0;
    normalizedErr.code = backendPayload?.error?.code || (error?.response ? "API_ERROR" : "NETWORK_UNAVAILABLE");
    normalizedErr.isNetworkError = !error?.response;
    return Promise.reject(normalizedErr);
  }
);
