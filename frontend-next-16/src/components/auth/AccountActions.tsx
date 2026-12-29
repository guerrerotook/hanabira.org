"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { invalidateTokenCache } from "@/utils/api";
import { useUser } from "@/lib/localUser";

export default function AccountActions({ onNavigate }: { onNavigate?: () => void }) {
  const router = useRouter();
  const { user, isLoading, checkSession } = useUser();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function signOut() {
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/f-api/v1/auth/logout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: "{}",
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(typeof data.error === "string" ? data.error : "Could not sign out.");
      }
      invalidateTokenCache();
      await checkSession();
      onNavigate?.();
      router.replace("/");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not sign out.");
    } finally {
      setBusy(false);
    }
  }

  if (isLoading) {
    return <span className="text-sm text-gray-500 dark:text-gray-400">Checking account…</span>;
  }

  if (!user) {
    return (
      <div className="flex items-center gap-3 text-sm">
        <Link onClick={onNavigate} href="/login" className="font-semibold text-blue-700 dark:text-blue-300 hover:underline">
          Sign in
        </Link>
        <Link onClick={onNavigate} href="/register" className="rounded-md bg-blue-700 px-3 py-1.5 font-semibold text-white hover:bg-blue-800">
          Create account
        </Link>
      </div>
    );
  }

  return (
    <div className="flex min-w-0 items-center gap-3 text-sm">
      <span className="min-w-0 truncate text-gray-600 dark:text-[#d8dee9]" title={user.email}>
        {user.name || user.email}
      </span>
      <button
        type="button"
        onClick={signOut}
        disabled={busy}
        className="shrink-0 font-semibold text-blue-700 dark:text-blue-300 hover:underline disabled:opacity-60"
      >
        {busy ? "Signing out…" : "Sign out"}
      </button>
      {error && <span role="alert" className="text-xs text-red-700 dark:text-red-300">{error}</span>}
    </div>
  );
}
