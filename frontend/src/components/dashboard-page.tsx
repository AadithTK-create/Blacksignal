"use client";

import {
  Activity,
  AlertOctagon,
  ArrowDownRight,
  ArrowUpRight,
  Boxes,
  CircleDot,
  Database,
  Download,
  RefreshCw,
  ShieldAlert,
  Timer,
} from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiFetch, ApiError } from "@/lib/api";

type DashboardData = {
  generated_at: string;
  totals: { events: number; assets: number; alerts: number; new_alerts: number; open_incidents: number };
  ingestion_queue: { pending: number; processing: number; dead_letter: number };
  events_over_time: { date: string; count: number }[];
  alerts_over_time: { date: string; count: number }[];
  detection_activity: { rule_id: string; count: number }[];
  risk_overview: Record<string, number>;
  incidents_by_severity: Record<string, number>;
  top_affected_assets: { hostname: string; events: number }[];
  recent_incidents: {
    incident_id: string;
    title: string;
    severity: string;
    risk_score: number;
    status: string;
    created_at: string;
    affected_assets: string[];
    simulated?: boolean;
    contains_simulated_data?: boolean;
  }[];
  collectors: { collector_id: string; hostname: string; source: string; status: string; last_seen: string; events_received: number; is_healthy: boolean }[];
  simulated_events: number;
  data_source: string;
};

type Analyst = { role: string };

const severityColors: Record<string, string> = {
  critical: "#fb7185",
  high: "#fb923c",
  medium: "#facc15",
  low: "#34d399",
};

function formatCount(value: number) {
  return new Intl.NumberFormat("en-US").format(value);
}

function relativeTime(value?: string) {
  if (!value) return "Never seen";
  const minutes = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 60_000));
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes}m ago`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)}h ago`;
  return `${Math.floor(minutes / 1440)}d ago`;
}

export default function DashboardPage() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [importing, setImporting] = useState(false);

  const load = useCallback(async () => {
    try {
      const [dashboard, analyst] = await Promise.all([
        apiFetch<DashboardData>("/api/v1/dashboard"),
        apiFetch<Analyst>("/api/v1/auth/me"),
      ]);
      setError("");
      setData(dashboard);
      setIsAdmin(analyst.role === "admin");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Unable to load dashboard data");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => { void load(); }, 0);
    return () => window.clearTimeout(timer);
  }, [load]);

  async function importDemoData() {
    setImporting(true);
    setNotice("");
    try {
      const result = await apiFetch<{ events_inserted: number; alerts_created: number; notice: string }>(
        "/api/v1/demo/import",
        { method: "POST" },
      );
      setNotice(`${result.events_inserted} simulated events added; ${result.alerts_created} alerts created.`);
      await load();
    } catch (reason) {
      setNotice(reason instanceof ApiError && reason.status === 409
        ? "Simulated events are already in this database."
        : reason instanceof Error ? reason.message : "Demo import failed.");
    } finally {
      setImporting(false);
    }
  }

  const totals = data?.totals ?? { events: 0, assets: 0, alerts: 0, new_alerts: 0, open_incidents: 0 };
  const severity = data?.incidents_by_severity ?? {};
  const metrics = [
    { label: "Events collected", value: totals.events, detail: "All retained events", icon: Activity, tone: "cyan", href: "/events" },
    { label: "New alerts", value: totals.new_alerts, detail: `${formatCount(totals.alerts)} total alerts`, icon: ShieldAlert, tone: "rose", href: "/alerts?status=new" },
    { label: "Open incidents", value: totals.open_incidents, detail: "Open · investigating · contained", icon: AlertOctagon, tone: "amber", href: "/incidents" },
    { label: "Monitored assets", value: totals.assets, detail: "Registered assets", icon: Boxes, tone: "violet", href: "/assets" },
  ];

  return (
    <div className="space-y-7">
      <section className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="mb-2 flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-300/80">
            <span className="h-1.5 w-1.5 rounded-full bg-cyan-300" /> Security operations center
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100 sm:text-[28px]">Overview</h1>
          <p className="mt-1.5 text-sm text-slate-500">Live visibility across monitored assets, alerts, and investigations.</p>
        </div>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <button onClick={importDemoData} disabled={importing} className="inline-flex h-9 items-center gap-2 rounded-lg border border-white/[0.09] bg-white/[0.025] px-3 text-xs font-medium text-slate-300 transition hover:bg-white/[0.06] disabled:opacity-50">
              <Download size={14} />{importing ? "Importing…" : "Import demo data"}
            </button>
          )}
          <button onClick={() => { setLoading(true); void load(); }} disabled={loading} aria-label="Refresh dashboard" className="flex h-9 w-9 items-center justify-center rounded-lg border border-white/[0.09] bg-white/[0.025] text-slate-400 transition hover:bg-white/[0.06] hover:text-white disabled:opacity-50">
            <RefreshCw size={14} className={loading ? "animate-spin" : ""} />
          </button>
        </div>
      </section>

      {data?.simulated_events ? (
        <div className="flex items-start gap-3 rounded-xl border border-amber-300/15 bg-amber-300/[0.055] px-4 py-3 text-xs text-amber-100/85">
          <span className="mt-0.5 rounded border border-amber-300/20 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider text-amber-200">Demo data</span>
          <p>{data.simulated_events} simulated records are present in this database. They are labelled and were not collected from monitored systems.</p>
        </div>
      ) : null}
      {notice ? <div role="status" className="rounded-lg border border-cyan-300/15 bg-cyan-300/[0.05] px-4 py-3 text-xs text-cyan-100">{notice}</div> : null}
      {data?.ingestion_queue.dead_letter ? (
        <div role="alert" className="flex items-center gap-3 rounded-xl border border-rose-400/20 bg-rose-400/[0.06] px-4 py-3 text-xs text-rose-100">
          <AlertOctagon size={15} /> {formatCount(data.ingestion_queue.dead_letter)} event{data.ingestion_queue.dead_letter === 1 ? "" : "s"} need administrator review or retry.
        </div>
      ) : data && data.ingestion_queue.pending + data.ingestion_queue.processing > 0 ? (
        <div role="status" className="flex items-center gap-3 rounded-xl border border-cyan-300/15 bg-cyan-300/[0.05] px-4 py-3 text-xs text-cyan-100/85">
          <Timer size={15} /> {formatCount(data.ingestion_queue.pending + data.ingestion_queue.processing)} events are waiting for background analysis.
        </div>
      ) : null}
      {error ? (
        <div role="alert" className="flex items-center justify-between gap-4 rounded-xl border border-rose-400/20 bg-rose-400/[0.06] px-4 py-3 text-sm text-rose-100">
          <span>{error}</span><button onClick={() => void load()} className="shrink-0 text-xs underline underline-offset-4">Retry</button>
        </div>
      ) : null}

      <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {metrics.map((metric) => {
          const Icon = metric.icon;
          return (
            <Link key={metric.label} href={metric.href} className="group rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 transition hover:border-white/[0.13] hover:bg-[#0e1827] sm:p-5">
              <div className="flex items-start justify-between">
                <span className="text-xs font-medium text-slate-500">{metric.label}</span>
                <span className={`flex h-8 w-8 items-center justify-center rounded-lg ${metric.tone === "cyan" ? "bg-cyan-300/10 text-cyan-300" : metric.tone === "rose" ? "bg-rose-400/10 text-rose-300" : metric.tone === "amber" ? "bg-amber-300/10 text-amber-200" : "bg-violet-300/10 text-violet-200"}`}><Icon size={16} /></span>
              </div>
              <div className="mt-4 flex items-baseline gap-2">
                <span className="text-[30px] font-semibold tracking-tight text-slate-100">{loading ? "—" : formatCount(metric.value)}</span>
                {!loading && metric.value > 0 ? <ArrowUpRight size={14} className="text-slate-500" /> : null}
              </div>
              <div className="mt-1 text-[11px] text-slate-600">{metric.detail}</div>
            </Link>
          );
        })}
      </section>

      <section className="grid gap-4 xl:grid-cols-[minmax(0,1.65fr)_minmax(300px,0.85fr)]">
        <div className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:p-5">
          <div className="mb-5 flex items-start justify-between">
            <div><h2 className="text-sm font-semibold text-slate-200">Event activity</h2><p className="mt-1 text-[11px] text-slate-600">Events ingested per UTC day · last 7 days</p></div>
            <span className="flex items-center gap-1.5 rounded-md border border-white/[0.07] px-2 py-1 text-[10px] text-slate-500"><Database size={11} /> MongoDB</span>
          </div>
          <div className="h-[230px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data?.events_over_time ?? []} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
                <defs><linearGradient id="eventFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#38bdf8" stopOpacity={0.2} /><stop offset="95%" stopColor="#38bdf8" stopOpacity={0} /></linearGradient></defs>
                <CartesianGrid stroke="#ffffff0b" vertical={false} />
                <XAxis dataKey="date" tickFormatter={(value: string) => value.slice(5)} axisLine={false} tickLine={false} tick={{ fill: "#64748b", fontSize: 10 }} dy={9} />
                <YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: "#64748b", fontSize: 10 }} />
                <Tooltip contentStyle={{ background: "#101a29", border: "1px solid #263447", borderRadius: 10, fontSize: 11 }} labelStyle={{ color: "#94a3b8" }} itemStyle={{ color: "#7dd3fc" }} />
                <Area type="monotone" dataKey="count" name="Events" stroke="#38bdf8" strokeWidth={2} fill="url(#eventFill)" activeDot={{ r: 4, strokeWidth: 0, fill: "#a5f3fc" }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
          {!loading && !error && totals.events === 0 ? <p className="mt-2 text-center text-[11px] text-slate-600">No events have been ingested yet. Chart values are zero until data arrives.</p> : null}
        </div>

        <div className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:p-5">
          <div className="mb-5"><h2 className="text-sm font-semibold text-slate-200">Incident severity</h2><p className="mt-1 text-[11px] text-slate-600">Unclosed incidents by severity</p></div>
          <div className="space-y-4">
            {["critical", "high", "medium", "low"].map((level) => {
              const count = severity[level] ?? 0;
              const total = Object.values(severity).reduce((sum, value) => sum + value, 0);
              const width = total ? Math.max(count ? 4 : 0, (count / total) * 100) : 0;
              return (
                <div key={level}>
                  <div className="mb-1.5 flex items-center justify-between text-[11px]">
                    <span className="flex items-center gap-2 capitalize text-slate-400"><span className="h-1.5 w-1.5 rounded-full" style={{ background: severityColors[level] }} />{level}</span>
                    <span className="font-medium tabular-nums text-slate-300">{loading ? "—" : count}</span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.05]"><div className="h-full rounded-full transition-all" style={{ width: `${width}%`, background: severityColors[level] }} /></div>
                </div>
              );
            })}
          </div>
          <Link href="/incidents" className="mt-7 flex items-center justify-between border-t border-white/[0.06] pt-4 text-[11px] text-slate-500 hover:text-cyan-200">
            View incidents <ArrowUpRight size={13} />
          </Link>
        </div>
      </section>

      <section className="grid gap-4 xl:grid-cols-[minmax(0,1.65fr)_minmax(300px,0.85fr)]">
        <div className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:p-5">
          <div className="mb-5"><h2 className="text-sm font-semibold text-slate-200">Alert trend</h2><p className="mt-1 text-[11px] text-slate-600">Persisted alerts per UTC day · last 7 days</p></div>
          <div className="h-[190px] w-full"><ResponsiveContainer width="100%" height="100%"><LineChart data={data?.alerts_over_time ?? []} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}><CartesianGrid stroke="#ffffff0b" vertical={false} /><XAxis dataKey="date" tickFormatter={(value: string) => value.slice(5)} axisLine={false} tickLine={false} tick={{ fill: "#64748b", fontSize: 10 }} dy={9} /><YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: "#64748b", fontSize: 10 }} /><Tooltip contentStyle={{ background: "#101a29", border: "1px solid #263447", borderRadius: 10, fontSize: 11 }} /><Line type="monotone" dataKey="count" name="Alerts" stroke="#fb7185" strokeWidth={2} dot={{ r: 2, fill: "#fb7185" }} /></LineChart></ResponsiveContainer></div>
          {!loading && (data?.totals.alerts ?? 0) === 0 ? <p className="mt-1 text-center text-[11px] text-slate-600">No alerts are recorded yet.</p> : null}
        </div>
        <div className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:p-5"><div className="mb-5"><h2 className="text-sm font-semibold text-slate-200">Open incident risk</h2><p className="mt-1 text-[11px] text-slate-600">Transparent stored risk bands</p></div><div className="space-y-4">{["critical", "high", "medium", "low"].map((level) => { const count = data?.risk_overview[level] ?? 0; const total = Object.values(data?.risk_overview ?? {}).reduce((sum, value) => sum + value, 0); const width = total ? (count / total) * 100 : 0; return <div key={level}><div className="mb-1.5 flex justify-between text-[11px]"><span className="capitalize text-slate-400">{level}</span><span className="tabular-nums text-slate-300">{loading ? "—" : count}</span></div><div className="h-1.5 overflow-hidden rounded-full bg-white/[0.05]"><div className="h-full rounded-full bg-cyan-300/70" style={{ width: `${width}%` }} /></div></div>; })}</div><Link href="/incidents" className="mt-6 flex justify-between border-t border-white/[0.06] pt-4 text-[11px] text-slate-500 hover:text-cyan-200">Review risk-ranked incidents <ArrowUpRight size={13} /></Link></div>
      </section>

      <section className="grid gap-4 xl:grid-cols-2">
        <div className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:p-5"><div className="mb-4"><h2 className="text-sm font-semibold text-slate-200">Top affected assets</h2><p className="mt-1 text-[11px] text-slate-600">Event volume over the last seven days</p></div>{data?.top_affected_assets.length ? <div className="h-[200px]"><ResponsiveContainer width="100%" height="100%"><BarChart data={data.top_affected_assets} layout="vertical" margin={{ top: 2, right: 12, left: 20, bottom: 2 }}><CartesianGrid stroke="#ffffff0b" horizontal={false} /><XAxis type="number" allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: "#64748b", fontSize: 10 }} /><YAxis type="category" dataKey="hostname" width={110} axisLine={false} tickLine={false} tick={{ fill: "#94a3b8", fontSize: 10 }} /><Tooltip contentStyle={{ background: "#101a29", border: "1px solid #263447", borderRadius: 10, fontSize: 11 }} /><Bar dataKey="events" name="Events" fill="#38bdf8" radius={[0, 4, 4, 0]} /></BarChart></ResponsiveContainer></div> : <p className="flex min-h-40 items-center justify-center text-xs text-slate-600">No event activity recorded in this period.</p>}</div>
        <div className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:p-5"><div className="mb-4"><h2 className="text-sm font-semibold text-slate-200">Detection activity</h2><p className="mt-1 text-[11px] text-slate-600">Alert volume by implemented rule</p></div>{data?.detection_activity.length ? <div className="space-y-3">{data.detection_activity.map((item) => <Link key={item.rule_id} href="/detections" className="flex items-center justify-between gap-3 rounded-lg border border-white/[0.05] px-3 py-2.5 hover:bg-white/[0.025]"><span className="text-xs text-slate-300">{item.rule_id}</span><span className="font-mono text-xs tabular-nums text-cyan-200">{item.count}</span></Link>)}</div> : <p className="flex min-h-40 items-center justify-center text-xs text-slate-600">No detection alerts are recorded yet.</p>}</div>
      </section>

      <section className="grid gap-4 xl:grid-cols-2">
        <div className="overflow-hidden rounded-xl border border-white/[0.07] bg-[#0c1421]">
          <div className="flex items-center justify-between border-b border-white/[0.06] px-4 py-4 sm:px-5">
            <div><h2 className="text-sm font-semibold text-slate-200">Recent incidents</h2><p className="mt-1 text-[11px] text-slate-600">Most recently updated investigations</p></div>
            <Link href="/incidents" className="text-[11px] text-cyan-300/80 hover:text-cyan-200">View all</Link>
          </div>
          {data?.recent_incidents.length ? (
            <div className="divide-y divide-white/[0.045]">
              {data.recent_incidents.map((incident) => (
                <Link href={`/incidents/${incident.incident_id}`} key={incident.incident_id} className="flex items-center gap-3 px-4 py-3 transition hover:bg-white/[0.025] sm:px-5">
                  <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-rose-400/[0.08] text-rose-300"><ShieldAlert size={15} /></span>
                  <span className="min-w-0 flex-1"><span className="block truncate text-xs font-medium text-slate-300">{incident.title}</span><span className="mt-1 block truncate text-[10px] text-slate-600">{incident.affected_assets.join(", ")}{incident.contains_simulated_data ? ` · ${incident.simulated ? "simulated" : "contains simulated evidence"}` : ""}</span></span>
                  <span className="text-right"><span className="block text-xs font-semibold tabular-nums text-slate-300">{incident.risk_score}</span><span className="mt-1 block text-[9px] uppercase tracking-wide text-slate-600">risk</span></span>
                  <span className="hidden w-20 text-right text-[10px] capitalize text-slate-500 sm:block">{relativeTime(incident.created_at)}</span>
                </Link>
              ))}
            </div>
          ) : <div className="flex min-h-32 items-center justify-center px-5 text-center text-xs text-slate-600">No incidents yet. Detection alerts will open incidents when related activity is correlated.</div>}
        </div>

        <div className="overflow-hidden rounded-xl border border-white/[0.07] bg-[#0c1421]">
          <div className="flex items-center justify-between border-b border-white/[0.06] px-4 py-4 sm:px-5">
            <div><h2 className="text-sm font-semibold text-slate-200">Collector health</h2><p className="mt-1 text-[11px] text-slate-600">Last heartbeat recorded by the API</p></div>
            <Link href="/assets" className="text-[11px] text-cyan-300/80 hover:text-cyan-200">View assets</Link>
          </div>
          {data?.collectors.length ? (
            <div className="divide-y divide-white/[0.045]">
              {data.collectors.slice(0, 5).map((collector) => {
                const healthy = collector.is_healthy;
                return (
                  <div key={collector.collector_id} className="flex items-center gap-3 px-4 py-3 sm:px-5">
                    <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${healthy ? "bg-emerald-300/[0.08] text-emerald-300" : collector.status === "demo" ? "bg-amber-300/[0.08] text-amber-200" : "bg-slate-400/[0.08] text-slate-400"}`}><CircleDot size={15} /></span>
                    <span className="min-w-0 flex-1"><span className="block truncate text-xs font-medium text-slate-300">{collector.hostname}</span><span className="mt-1 block text-[10px] uppercase text-slate-600">{collector.source.replaceAll("_", " ")}</span></span>
                    <span className="text-right"><span className={`block text-[10px] font-medium ${healthy ? "text-emerald-300" : collector.status === "demo" ? "text-amber-200" : "text-slate-500"}`}>{collector.status === "demo" ? "SIMULATED" : healthy ? "HEALTHY" : "STALE"}</span><span className="mt-1 block text-[10px] text-slate-600">{relativeTime(collector.last_seen)}</span></span>
                    <span className="hidden w-14 text-right text-[10px] tabular-nums text-slate-500 sm:block">{formatCount(collector.events_received)}</span>
                  </div>
                );
              })}
            </div>
          ) : <div className="flex min-h-32 flex-col items-center justify-center px-5 text-center"><Timer size={18} className="mb-2 text-slate-700" /><p className="text-xs text-slate-600">No collectors have checked in.</p><p className="mt-1 text-[10px] text-slate-700">Register an asset and configure an authorized collector to begin.</p></div>}
        </div>
      </section>

      <footer className="flex flex-col justify-between gap-2 border-t border-white/[0.06] pt-4 text-[10px] text-slate-600 sm:flex-row">
        <span className="flex items-center gap-1.5"><Database size={11} /> Metrics are queried from persisted database records.</span>
        <span className="flex items-center gap-1.5"><ArrowDownRight size={11} /> Updated {data?.generated_at ? new Date(data.generated_at).toLocaleTimeString() : "—"}</span>
      </footer>
    </div>
  );
}
