import type { ReactNode } from "react";
import { Suspense } from "react";
import { AppShell } from "@/components/app-shell";

// AppShell verifies the session before rendering protected workspace content.
export const instant = false;

export default function WorkspaceLayout({
  children,
}: Readonly<{ children: ReactNode }>) {
  return (
    <Suspense fallback={<main className="flex min-h-screen items-center justify-center bg-[#080d16] text-sm text-slate-400">Loading BLACKSIGNAL workspace…</main>}>
      <AppShell>{children}</AppShell>
    </Suspense>
  );
}
