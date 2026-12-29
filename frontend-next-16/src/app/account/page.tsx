"use client";

import Link from "next/link";
import AccountActions from "@/components/auth/AccountActions";
import { useUser } from "@/lib/localUser";

export default function AccountPage() {
  const { user, isLoading, error } = useUser();

  return (
    <main className="mx-auto max-w-3xl px-4 py-10">
      <h1 className="text-3xl font-bold text-gray-900 dark:text-[#eceff4]">Your account</h1>
      {isLoading ? (
        <p className="mt-4 text-gray-600 dark:text-[#d8dee9]">Checking your account…</p>
      ) : user ? (
        <section className="mt-6 rounded-xl border border-gray-200 dark:border-[#4c566a] bg-white dark:bg-[#3b4252] p-6">
          <dl className="space-y-4">
            <div>
              <dt className="text-sm text-gray-500 dark:text-gray-400">Name</dt>
              <dd className="font-medium text-gray-900 dark:text-[#eceff4]">{user.name || "—"}</dd>
            </div>
            <div>
              <dt className="text-sm text-gray-500 dark:text-gray-400">Email</dt>
              <dd className="font-medium text-gray-900 dark:text-[#eceff4]">{user.email}</dd>
            </div>
          </dl>
          <div className="mt-6 border-t border-gray-200 dark:border-[#4c566a] pt-4">
            <AccountActions />
          </div>
        </section>
      ) : (
        <section className="mt-6 rounded-xl border border-gray-200 dark:border-[#4c566a] bg-white dark:bg-[#3b4252] p-6">
          <p className="text-gray-700 dark:text-[#d8dee9]">
            {error ? "Your session could not be checked." : "You are not signed in."}
          </p>
          <Link href="/login?returnTo=%2Faccount" className="mt-4 inline-block font-semibold text-blue-700 dark:text-blue-300 hover:underline">
            Sign in
          </Link>
        </section>
      )}
    </main>
  );
}
