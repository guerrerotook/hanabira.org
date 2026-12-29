"use client";

import { useUser } from "@/lib/localUser";
import AccountActions from "@/components/auth/AccountActions";

export default function UserDisplay({ hideIdentity = false }: { hideIdentity?: boolean }) {
  const { user } = useUser();

  return (
    <div className="flex min-w-0 items-center justify-between gap-2 px-2 py-0.5">
      <div className="flex flex-col">
        {user && (
          <span className="text-[11px] font-semibold text-primary dark:text-white truncate">
            {hideIdentity ? '••••••' : user.name}
          </span>
        )}
        <AccountActions />
      </div>
    </div>
  );
}
