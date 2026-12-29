"use client";

import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { invalidateTokenCache } from "@/utils/api";

export interface LocalUser {
  sub: string;
  name: string;
  nickname: string;
  email: string;
  role?: string;
  picture?: string;
  [key: string]: unknown;
}

interface UserContextValue {
  user: LocalUser | null;
  isLoading: boolean;
  error?: Error;
  invalidate: () => void;
  checkSession: () => Promise<LocalUser | null>;
  clearSession: () => void;
}

const UserContext = createContext<UserContextValue | null>(null);

export function UserProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<LocalUser | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<Error>();
  const [attempt, setAttempt] = useState(0);
  const requestGeneration = useRef(0);

  const checkSession = useCallback(async () => {
    const generation = ++requestGeneration.current;
    invalidateTokenCache();
    try {
      const response = await fetch("/api/token", { cache: "no-store" });
      if (response.status === 401) {
        if (generation !== requestGeneration.current) return null;
        setUser(null);
        setError(undefined);
        return null;
      }
      if (!response.ok) throw new Error(`Could not check session (status: ${response.status})`);
      const session = await response.json();
      if (!session.user || typeof session.user.sub !== "string") {
        throw new Error("The session response did not include a valid user.");
      }
      const currentUser = session.user as LocalUser;
      if (generation !== requestGeneration.current) return null;
      setUser(currentUser);
      setError(undefined);
      return currentUser;
    } catch (reason) {
      const failure = reason instanceof Error ? reason : new Error("Could not check session.");
      if (generation === requestGeneration.current) setError(failure);
      throw failure;
    } finally {
      if (generation === requestGeneration.current) setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void checkSession().catch(() => {});
  }, [checkSession, attempt]);

  useEffect(() => {
    const refreshOnFocus = () => {
      void checkSession().catch(() => {});
    };
    window.addEventListener("focus", refreshOnFocus);
    return () => window.removeEventListener("focus", refreshOnFocus);
  }, [checkSession]);

  const clearSession = useCallback(() => {
    requestGeneration.current += 1;
    invalidateTokenCache();
    setUser(null);
    setError(undefined);
    setIsLoading(false);
  }, []);

  const value: UserContextValue = {
    user,
    isLoading,
    error,
    checkSession,
    clearSession,
    invalidate: () => setAttempt((current) => current + 1),
  };
  return <UserContext.Provider value={value}>{children}</UserContext.Provider>;
}

export function useUser(): UserContextValue {
  const context = useContext(UserContext);
  if (!context) throw new Error("useUser must be used within UserProvider.");
  return context;
}
