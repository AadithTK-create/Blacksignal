"use client";

import { ArrowRight, Fingerprint, ShieldCheck, ShieldOff } from "lucide-react";
import { useRouter } from "next/navigation";
import { FormEvent, useEffect, useState } from "react";
import { API_BASE, ApiError } from "@/lib/api";

type LoginResponse = { user: { id: string; username: string; role: string; organization_slug: string } };
type AuthMethods = { local_enabled: boolean; oidc_enabled: boolean; oidc_start_url: string | null };

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [organizationSlug, setOrganizationSlug] = useState("default");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [authMethods, setAuthMethods] = useState<AuthMethods | null>(null);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(() => {
      void fetch(`${API_BASE}/api/v1/auth/methods`, { cache: "no-store" })
        .then(async (response) => {
          if (!response.ok) throw new Error("Could not load sign-in methods");
          return await response.json() as AuthMethods;
        })
        .then((methods) => { if (active) setAuthMethods(methods); })
        .catch(() => { if (active) setError("BLACKSIGNAL could not load its sign-in configuration. Check that the API is running."); });
      if (new URLSearchParams(window.location.search).has("sso_error")) {
        setError("Organization SSO sign-in failed. Contact your administrator if the problem continues.");
      }
    }, 0);
    return () => { active = false; window.clearTimeout(timer); };
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      const response = await fetch(`${API_BASE}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ organization_slug: organizationSlug, username, password }),
      });
      const result = await response.json().catch(() => ({})) as LoginResponse & { detail?: string };
      if (!response.ok) throw new ApiError(result.detail ?? "Sign-in failed", response.status);
      router.replace("/");
      router.refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Unable to sign in");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="relative flex min-h-screen items-center justify-center overflow-hidden bg-[#080d16] px-5 py-12 text-slate-100">
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_50%_0%,rgba(34,211,238,0.085),transparent_44%)]" />
      <div className="pointer-events-none absolute inset-0 opacity-[0.12] [background-image:linear-gradient(rgba(148,163,184,0.08)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.08)_1px,transparent_1px)] [background-size:48px_48px] [mask-image:linear-gradient(to_bottom,black,transparent_85%)]" />
      <section className="relative w-full max-w-[420px]">
        <div className="mb-9 flex flex-col items-center text-center">
          <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border border-cyan-300/20 bg-cyan-300/[0.08] text-cyan-200 shadow-[0_0_40px_rgba(34,211,238,0.09)]">
            <ShieldCheck size={24} strokeWidth={1.7} />
          </div>
          <p className="text-sm font-semibold tracking-[0.22em]">BLACKSIGNAL</p>
          <p className="mt-2 text-[10px] font-medium tracking-[0.2em] text-slate-600">SECURITY OPERATIONS PLATFORM</p>
        </div>

        <div className="rounded-2xl border border-white/[0.08] bg-[#0d1522]/95 p-6 shadow-2xl shadow-black/30 sm:p-8">
          <div className="mb-7">
            <h1 className="text-xl font-semibold tracking-tight">Analyst sign in</h1>
            <p className="mt-1.5 text-xs leading-5 text-slate-500">{authMethods?.local_enabled ? "Choose your organization, then sign in with your BLACKSIGNAL account." : "Sign in through your organization identity provider."}</p>
          </div>

          {error ? <p role="alert" className="mb-4 rounded-lg border border-rose-400/20 bg-rose-400/[0.06] px-3 py-2.5 text-xs text-rose-200">{error}</p> : null}
          {authMethods?.oidc_enabled && authMethods.oidc_start_url ? <a href={`${API_BASE}${authMethods.oidc_start_url}`} className="mb-5 flex h-11 w-full items-center justify-center gap-2 rounded-lg border border-cyan-300/25 bg-cyan-300/[0.08] text-xs font-semibold text-cyan-100 transition hover:bg-cyan-300/[0.13]"><ShieldCheck size={15} /> Continue with organization SSO <ArrowRight size={14} /></a> : null}

          {authMethods === null ? <p className="py-4 text-center text-xs text-slate-500">Loading sign-in options…</p> : authMethods.local_enabled ? <form onSubmit={submit} className="space-y-4">
            <label className="block">
              <span className="mb-1.5 block text-[11px] font-medium text-slate-400">Organization</span>
              <input autoComplete="organization" required maxLength={63} pattern="[a-z0-9]([a-z0-9-]*[a-z0-9])?" value={organizationSlug} onChange={(event) => setOrganizationSlug(event.target.value.toLowerCase())} className="h-11 w-full rounded-lg border border-white/[0.09] bg-[#080d16] px-3 text-sm outline-none transition placeholder:text-slate-700 focus:border-cyan-300/40" placeholder="default" />
            </label>
            <label className="block">
              <span className="mb-1.5 block text-[11px] font-medium text-slate-400">Username</span>
              <span className="flex h-11 items-center gap-2.5 rounded-lg border border-white/[0.09] bg-[#080d16] px-3 focus-within:border-cyan-300/40">
                <Fingerprint size={15} className="text-slate-600" />
                <input autoComplete="username" required value={username} onChange={(event) => setUsername(event.target.value)} className="h-full min-w-0 flex-1 bg-transparent text-sm outline-none placeholder:text-slate-700" placeholder="analyst.name" />
              </span>
            </label>
            <label className="block">
              <span className="mb-1.5 block text-[11px] font-medium text-slate-400">Password</span>
              <input autoComplete="current-password" type="password" required minLength={12} value={password} onChange={(event) => setPassword(event.target.value)} className="h-11 w-full rounded-lg border border-white/[0.09] bg-[#080d16] px-3 text-sm outline-none transition placeholder:text-slate-700 focus:border-cyan-300/40" placeholder="Enter your password" />
            </label>
            <button disabled={loading} className="group mt-2 flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-cyan-300 text-xs font-semibold text-[#06202a] transition hover:bg-cyan-200 disabled:cursor-wait disabled:opacity-60">
              {loading ? "Authenticating…" : "Sign in securely"}<ArrowRight size={14} className="transition group-hover:translate-x-0.5" />
            </button>
          </form> : null}

          <div className="mt-6 flex items-start gap-2.5 rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
            <ShieldOff size={14} className="mt-0.5 shrink-0 text-slate-500" />
            <p className="text-[10px] leading-4 text-slate-500">Accounts are created by an administrator. There is no public registration. Session cookies are HTTP-only and expire automatically.</p>
          </div>
        </div>

        <p className="mt-5 text-center text-[10px] text-slate-700">For authorized security monitoring and incident investigation.</p>
      </section>
    </main>
  );
}
