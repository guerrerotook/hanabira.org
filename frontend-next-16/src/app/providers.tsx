"use client";

import { ReactNode } from "react";
import { DossierProvider } from "@/components/knowledge/DossierProvider";
import { UserProvider } from "@/lib/localUser";

interface ProvidersProps {
  children: ReactNode;
}

export function Providers({ children }: ProvidersProps) {
  // One word dossier for every page: useDossier().open(word, lang)
  return (
    <DossierProvider>
      <UserProvider>{children}</UserProvider>
    </DossierProvider>
  );
}
