"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { FormEvent, useState } from "react";
import { useUser } from "@/lib/localUser";

type AuthMode = "login" | "register";

export default function AuthForm({ mode }: { mode: AuthMode }) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { checkSession } = useUser();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const returnTo = searchParams.get("returnTo");
  const destination = returnTo && returnTo.startsWith("/") && !returnTo.startsWith("//") &&
    !["\\", "\t", "\r", "\n"].some((character) => returnTo.includes(character))
    ? returnTo
    : "/user-dashboard";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const response = await fetch(`/f-api/v1/auth/${mode === "login" ? "login" : "register"}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ email, password, ...(mode === "register" ? { name } : {}) }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        setError(typeof data.error === "string" ? data.error : "Could not sign in. Please try again.");
        return;
      }
      if (typeof data.user?.sub !== "string") {
        setError("The server did not return a signed-in account. Please try again.");
        return;
      }
      const sessionUser = await checkSession();
      if (!sessionUser || sessionUser.sub !== data.user.sub) {
        setError("Your account could not be verified. Please retry signing in.");
        return;
      }
      router.replace(destination);
    } catch {
      setError("Could not reach the server. Check your connection and try again.");
    } finally {
      setSubmitting(false);
    }
  }

  const registering = mode === "register";
  return (
    <main className="min-h-screen flex items-center justify-center bg-gray-50 dark:bg-[#2e3440] px-4 py-12">
      <section className="w-full max-w-md rounded-2xl border border-gray-200 dark:border-[#4c566a] bg-white dark:bg-[#3b4252] p-8 shadow-lg">
        <Link href="/" className="text-sm font-semibold text-blue-700 dark:text-blue-300 hover:underline">
          ← Hanabira
        </Link>
        <h1 className="mt-6 text-2xl font-bold text-gray-900 dark:text-[#eceff4]">
          {registering ? "Create your account" : "Sign in"}
        </h1>
        <p className="mt-2 text-sm text-gray-600 dark:text-[#d8dee9]">
          {registering
            ? "Create an account to save your progress and use personal learning tools."
            : "Sign in to continue to your learning account."}
        </p>

        <form className="mt-6 space-y-4" onSubmit={submit}>
          {registering && (
            <label className="block text-sm font-medium text-gray-700 dark:text-[#d8dee9]">
              Name <span className="font-normal text-gray-500">(optional)</span>
              <input
                autoComplete="name"
                maxLength={64}
                value={name}
                onChange={(event) => setName(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-gray-300 dark:border-[#4c566a] bg-white dark:bg-[#2e3440] px-3 py-2 text-gray-900 dark:text-white"
              />
            </label>
          )}
          <label className="block text-sm font-medium text-gray-700 dark:text-[#d8dee9]">
            Email
            <input
              type="email"
              autoComplete="email"
              required
              maxLength={254}
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              className="mt-1 block w-full rounded-lg border border-gray-300 dark:border-[#4c566a] bg-white dark:bg-[#2e3440] px-3 py-2 text-gray-900 dark:text-white"
            />
          </label>
          <label className="block text-sm font-medium text-gray-700 dark:text-[#d8dee9]">
            Password
            <input
              type="password"
              autoComplete={registering ? "new-password" : "current-password"}
              required
              minLength={registering ? 8 : undefined}
              maxLength={256}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="mt-1 block w-full rounded-lg border border-gray-300 dark:border-[#4c566a] bg-white dark:bg-[#2e3440] px-3 py-2 text-gray-900 dark:text-white"
            />
            {registering && <span className="mt-1 block text-xs text-gray-500">Use at least 8 characters.</span>}
          </label>
          {error && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{error}</p>}
          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-blue-700 px-4 py-2.5 font-semibold text-white hover:bg-blue-800 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting ? "Please wait…" : registering ? "Create account" : "Sign in"}
          </button>
        </form>

        <p className="mt-5 text-center text-sm text-gray-600 dark:text-[#d8dee9]">
          {registering ? "Already have an account?" : "New to Hanabira?"}{" "}
          <Link
            href={`${registering ? "/login" : "/register"}${returnTo ? `?returnTo=${encodeURIComponent(returnTo)}` : ""}`}
            className="font-semibold text-blue-700 dark:text-blue-300 hover:underline"
          >
            {registering ? "Sign in" : "Create an account"}
          </Link>
        </p>
      </section>
    </main>
  );
}
