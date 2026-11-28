"use client";
import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { api, refreshSession, Session, setSession } from "@/lib/api";
const AuthContext = createContext<{ session: Session | null; ready: boolean; login: (email: string, password: string, totp?: string) => Promise<void>; logout: () => Promise<void> }>({ session: null, ready: false, login: async () => {}, logout: async () => {} });
export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setCurrent] = useState<Session | null>(null); const [ready, setReady] = useState(false);
  useEffect(() => { refreshSession().then(s => { setCurrent(s); setReady(true); }); }, []);
  const value = useMemo(() => ({ session, ready,
    login: async (email: string, password: string, totp?: string) => { const s = await api<Session>("/v1/auth/login", { method: "POST", body: JSON.stringify({ email, password, ...(totp ? { totp_code: totp } : {}) }) }); setSession(s); setCurrent(s); },
    logout: async () => { try { await api("/v1/auth/logout", { method: "POST" }); } finally { setSession(null); setCurrent(null); } },
  }), [session, ready]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
export const useAuth = () => useContext(AuthContext);
