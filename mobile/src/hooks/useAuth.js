import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { registerUnauthorizedHandler } from "../api/client";
import {
  fetchCurrentUser,
  loginRequest,
  logoutRequest,
} from "../services/authService";
import { initializeApiBaseUrl } from "../utils/config";
import {
  clearAccessToken,
  getAccessToken,
  saveAccessToken,
} from "../utils/storage";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [initializing, setInitializing] = useState(true);
  const [sessionExpiredMessage, setSessionExpiredMessage] = useState("");

  const handleSessionInvalidated = useCallback(() => {
    setUser(null);
    setSessionExpiredMessage("Session expired or unauthorized. Please sign in again.");
  }, []);

  useEffect(() => {
    registerUnauthorizedHandler(handleSessionInvalidated);
    return () => registerUnauthorizedHandler(null);
  }, [handleSessionInvalidated]);

  const restoreSession = useCallback(async () => {
    setInitializing(true);
    try {
      await initializeApiBaseUrl();
      const token = await getAccessToken();
      if (!token) {
        setUser(null);
        return;
      }
      const me = await fetchCurrentUser();
      setUser(me);
      setSessionExpiredMessage("");
    } catch {
      await clearAccessToken();
      setUser(null);
    } finally {
      setInitializing(false);
    }
  }, []);

  useEffect(() => {
    restoreSession();
  }, [restoreSession]);

  const signIn = useCallback(async (email, password) => {
    const res = await loginRequest(email, password);
    if (!res?.access_token) {
      throw new Error("Backend login response did not include an access token.");
    }
    await saveAccessToken(res.access_token);
    setUser(res.user);
    setSessionExpiredMessage("");
    return res.user;
  }, []);

  const signOut = useCallback(async () => {
    await logoutRequest();
    await clearAccessToken();
    setUser(null);
  }, []);

  const canEditInvestigation = useCallback(
    (investigation) => {
      if (!user || !investigation || user.role === "VIEWER") return false;
      if (user.role === "ADMIN") return true;
      if (investigation.created_by === user.id) return true;
      const member = (investigation.members || []).find((m) => m.user_id === user.id);
      return member?.permission === "OWNER" || member?.permission === "EDITOR";
    },
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        initializing,
        isAuthenticated: Boolean(user),
        sessionExpiredMessage,
        clearSessionMessage: () => setSessionExpiredMessage(""),
        signIn,
        signOut,
        restoreSession,
        canEditInvestigation,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
