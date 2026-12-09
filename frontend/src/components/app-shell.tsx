"use client";

import {
  Activity,
  AlertTriangle,
  Boxes,
  Bug,
  ChevronDown,
  FileText,
  Fingerprint,
  LayoutDashboard,
  LogOut,
  Menu,
  Search,
  ShieldCheck,
  ShieldEllipsis,
  X,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { FormEvent, ReactNode, useEffect, useState } from "react";
import { apiFetch, ApiError } from "@/lib/api";

type Analyst = { id: string; username: string; role: string; organization_slug: string };
type HealthResponse = { status: string; services: { api: string; mongodb: string } };

const navigation = [
  { label: "Overview", href: "/", icon: LayoutDashboard, group: "Workspace" },
  { label: "Alerts", href: "/alerts", icon: AlertTriangle, group: "Workspace" },
  { label: "Incidents", href: "/incidents", icon: ShieldEllipsis, group: "Workspace" },
  { label: "Event explorer", href: "/events", icon: Activity, group: "Workspace" },
  { label: "Assets", href: "/assets", icon: Boxes, group: "Manage" },
  { label: "Detection rules", href: "/detections", icon: Bug, group: "Manage" },
  { label: "Threat intelligence", href: "/threat-intel", icon: Fingerprint, group: "Manage" },
  { label: "Reports", href: "/reports", icon: FileText, group: "Manage" },
  { label: "Audit logs", href: "/audit", icon: ShieldCheck, group: "Manage" },
];

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [analyst, setAnalyst] = useState<Analyst | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [ready, setReady] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const [search, setSearch] = useState("");

  useEffect(() => {
    let active = true;
    Promise.all([
      apiFetch<Analyst>("/api/v1/auth/me"),
      apiFetch<HealthResponse>("/api/v1/health").catch(() => null),
    ])
      .then(([profile, serviceHealth]) => {
        if (!active) return;
        setAnalyst(profile);
        setHealth(serviceHealth);
        setReady(true);
      })
      .catch((error: unknown) => {
        if (!active) return;
        if (error instanceof ApiError && error.status === 401) {
          router.replace("/login");
          return;
        }
        setReady(true);
      });
    return () => {
      active = false;
    };
  }, [pathname, router]);

  function handleSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const query = search.trim();
    router.push(query ? `/events?search=${encodeURIComponent(query)}` : "/events");
    setMobileNav(false);
  }

  async function handleLogout() {
    try {
      await apiFetch<void>("/api/v1/auth/logout", { method: "POST" });
    } finally {
      router.replace("/login");
    }
  }

  if (!ready) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-[#080d16] text-sm text-slate-400">
        <span className="mr-3 h-2 w-2 animate-pulse rounded-full bg-cyan-400" />
        Connecting to BLACKSIGNAL…
      </main>
    );
  }
  if (!analyst) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-[#080d16] px-6 text-center text-sm text-slate-400">
        <div>
          <p>BLACKSIGNAL API is unavailable.</p>
          <p className="mt-2 text-xs text-slate-500">Start the backend, then refresh this page.</p>
        </div>
      </main>
    );
  }

  const groups = Array.from(new Set(navigation.map((item) => item.group)));
  const serviceOk = health?.status === "ok";

  return (
    <div className="min-h-screen bg-[#080d16] text-slate-100">
      {mobileNav && (
        <button
          aria-label="Close navigation"
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={() => setMobileNav(false)}
        />
      )}
      <aside className={`fixed inset-y-0 left-0 z-50 flex w-[248px] flex-col border-r border-white/[0.07] bg-[#0b111d] transition-transform lg:translate-x-0 ${mobileNav ? "translate-x-0" : "-translate-x-full"}`}>
        <div className="flex h-[76px] items-center gap-3 border-b border-white/[0.07] px-6">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-300/20 bg-cyan-300/[0.08] text-cyan-300">
            <ShieldCheck size={20} strokeWidth={1.8} />
          </div>
          <div>
            <div className="text-[15px] font-semibold tracking-[0.16em] text-slate-100">BLACKSIGNAL</div>
            <div className="mt-0.5 text-[9px] font-medium tracking-[0.21em] text-slate-500">SECURITY OPERATIONS</div>
          </div>
          <button className="ml-auto rounded-lg p-1 text-slate-400 lg:hidden" onClick={() => setMobileNav(false)} aria-label="Close sidebar">
            <X size={18} />
          </button>
        </div>

        <div className="px-4 pt-5">
          <div className="flex items-center gap-2 rounded-lg border border-emerald-400/10 bg-emerald-400/[0.045] px-3 py-2.5">
            <span className={`h-1.5 w-1.5 rounded-full ${serviceOk ? "bg-emerald-400" : "bg-amber-400"}`} />
            <span className="text-[11px] font-medium text-slate-300">{serviceOk ? "All services operational" : "Service status unavailable"}</span>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-5">
          {groups.map((group) => (
            <div key={group} className="mb-6">
              <p className="mb-2 px-3 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-600">{group}</p>
              <div className="space-y-1">
                {navigation.filter((item) => item.group === group).map((item) => {
                  const Icon = item.icon;
                  const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      onClick={() => setMobileNav(false)}
                      className={`group flex items-center gap-3 rounded-lg px-3 py-2.5 text-[13px] transition ${active ? "border border-cyan-300/[0.12] bg-cyan-300/[0.075] font-medium text-cyan-200" : "text-slate-400 hover:bg-white/[0.035] hover:text-slate-200"}`}
                    >
                      <Icon size={16} strokeWidth={1.8} className={active ? "text-cyan-300" : "text-slate-500 group-hover:text-slate-300"} />
                      {item.label}
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="border-t border-white/[0.07] p-3">
          <div className="flex items-center gap-3 rounded-xl p-2">
            <div className="flex h-9 w-9 items-center justify-center rounded-full border border-indigo-300/20 bg-indigo-400/10 text-xs font-semibold uppercase text-indigo-200">
              {analyst.username.slice(0, 2)}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs font-medium text-slate-200">{analyst.username}</div>
              <div className="mt-0.5 truncate text-[10px] capitalize text-slate-500">{analyst.role.replace("readonly", "read-only analyst")} · {analyst.organization_slug}</div>
            </div>
            <button aria-label="Sign out" title="Sign out" onClick={handleLogout} className="rounded-md p-2 text-slate-500 transition hover:bg-white/[0.06] hover:text-slate-200">
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      <div className="min-h-screen lg:pl-[248px]">
        <header className="sticky top-0 z-30 flex h-[76px] items-center justify-between border-b border-white/[0.07] bg-[#080d16]/90 px-4 backdrop-blur-xl sm:px-7 xl:px-10">
          <div className="flex min-w-0 items-center gap-3">
            <button className="rounded-lg border border-white/[0.08] p-2 text-slate-400 lg:hidden" aria-label="Open navigation" onClick={() => setMobileNav(true)}>
              <Menu size={18} />
            </button>
            <div className="hidden items-center gap-2 text-xs text-slate-500 sm:flex">
              <span>BLACKSIGNAL</span><span className="text-slate-700">/</span>
              <span className="truncate capitalize text-slate-300">{pathname === "/" ? "Overview" : pathname.slice(1).replaceAll("-", " ")}</span>
            </div>
          </div>
          <div className="flex items-center gap-3 sm:gap-5">
            <form onSubmit={handleSearch} className="hidden h-9 w-[230px] items-center gap-2 rounded-lg border border-white/[0.08] bg-white/[0.025] px-3 md:flex xl:w-[280px]">
              <Search size={15} className="shrink-0 text-slate-500" />
              <input aria-label="Search events" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search events…" className="min-w-0 flex-1 bg-transparent text-xs text-slate-200 outline-none placeholder:text-slate-600" />
              <kbd className="rounded border border-white/[0.08] px-1.5 py-0.5 text-[9px] text-slate-600">↵</kbd>
            </form>
            <div className="flex items-center gap-2 text-[11px] text-slate-500">
              <span className={`h-1.5 w-1.5 rounded-full ${serviceOk ? "bg-emerald-400" : "bg-amber-400"}`} />
              <span className="hidden sm:inline">{serviceOk ? "Connected" : "API unavailable"}</span>
            </div>
            <button onClick={() => router.push("/alerts?status=new")} aria-label="View new alerts" className="relative rounded-lg p-2 text-slate-400 transition hover:bg-white/[0.05] hover:text-white">
              <AlertTriangle size={17} />
            </button>
            <button className="hidden items-center gap-1 text-xs text-slate-400 sm:flex" aria-label="Analyst profile">
              {analyst.username}<ChevronDown size={13} />
            </button>
          </div>
        </header>
        <main className="mx-auto w-full max-w-[1600px] px-4 py-7 sm:px-7 xl:px-10">{children}</main>
      </div>
    </div>
  );
}
