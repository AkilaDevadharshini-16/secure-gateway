import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import * as api from "./api";
import type { Role } from "./types";

export interface SessionUser {
  username: string;
  role: Role;
}

interface AuthValue {
  user: SessionUser | null;
  signIn: (username: string, password: string) => Promise<void>;
  signOut: () => void;
}

const AuthContext = createContext<AuthValue | null>(null);

function loadUser(): SessionUser | null {
  const raw = api.getStoredUser();
  if (!raw || !api.getToken()) return null;
  try {
    const u = JSON.parse(raw);
    return typeof u?.username === "string" && typeof u?.role === "string" ? (u as SessionUser) : null;
  } catch {
    return null;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(loadUser);

  const signOut = useCallback(() => {
    api.clearSession();
    setUser(null);
  }, []);

  useEffect(() => {
    api.setUnauthorizedHandler(signOut);      // an expired or revoked token logs the user out
    return () => api.setUnauthorizedHandler(null);
  }, [signOut]);

  const signIn = useCallback(async (username: string, password: string) => {
    const res = await api.login(username.trim(), password);
    const next: SessionUser = { username: res.username, role: res.role };
    api.saveSession(res.access_token, JSON.stringify(next));
    setUser(next);
  }, []);

  const value = useMemo(() => ({ user, signIn, signOut }), [user, signIn, signOut]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
