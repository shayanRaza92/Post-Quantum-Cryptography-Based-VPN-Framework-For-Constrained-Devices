import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { api, setCsrf, setUnauthorizedHandler } from "./lib/api";
import { LiveProvider } from "./lib/live";
import Login from "./pages/Login";
const Logs = lazy(() => import("./pages/Logs"));
const Overview = lazy(() => import("./pages/Overview"));
const SettingsPage = lazy(() => import("./pages/Settings"));

interface AuthStatus { configured: boolean; logged_in: boolean; csrf: string | null }

export default function App() {
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const s = await api.get<AuthStatus>("/auth/status");
      setCsrf(s.csrf);
      setAuth(s);
      setError(null);
    } catch (e) {
      setError(`The dashboard backend is not reachable (${(e as Error).message}). Is ./run.sh running?`);
    }
  }, []);
  const loggedOut = useCallback(() => { setCsrf(null); setAuth(a => (a ? { ...a, logged_in: false, csrf: null } : a)); }, []);

  useEffect(() => { setUnauthorizedHandler(loggedOut); refresh(); }, [refresh, loggedOut]);

  if (error) return <div className="p-8 text-sm text-[#ff8a8a]">{error}</div>;
  if (!auth) return <div className="p-8 text-sm text-ink-2">Loading…</div>;
  if (!auth.logged_in) return <Login configured={auth.configured} onDone={refresh} />;

  const logout = async () => { try { await api.post("/auth/logout"); } finally { loggedOut(); } };
  return (
    <LiveProvider onLoggedOut={loggedOut}>
      <Layout onLogout={logout}>
        <Suspense fallback={<div className="text-sm text-ink-3">Loading…</div>}>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/logs" element={<Logs />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
        </Suspense>
      </Layout>
    </LiveProvider>
  );
}
