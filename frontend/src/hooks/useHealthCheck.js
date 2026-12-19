import { useCallback, useEffect, useState } from "react";
import { fetchApiHealth, fetchDatabaseHealth } from "../services/healthService";

export function useHealthCheck() {
  const [status, setStatus] = useState({
    loading: true,
    api: null,
    db: null,
    error: null,
  });

  const refresh = useCallback(async () => {
    setStatus((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const [api, db] = await Promise.all([fetchApiHealth(), fetchDatabaseHealth()]);
      setStatus({ loading: false, api, db, error: null });
    } catch (err) {
      setStatus({
        loading: false,
        api: null,
        db: null,
        error: err.message || "Unable to reach backend API.",
      });
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  return { ...status, refresh };
}
