"use client";

import { ArrowDown, ArrowUpRight, Plus, RefreshCw, Search } from "lucide-react";
import Link from "next/link";
import type { FormEvent } from "react";
import { useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

type Kind = "alerts" | "incidents" | "events" | "assets" | "detections" | "audit";
type Row = Record<string, unknown>;
type PageResult = { items: Row[]; page: number; page_size: number; total: number };

const configurations: Record<Kind, { title: string; eyebrow: string; description: string; endpoint: string; columns: { key: string; label: string }[]; empty: string }> = {
  alerts: {
    title: "Alerts", eyebrow: "Detection output", description: "Review evidence-backed detections and track analyst disposition.", endpoint: "/api/v1/alerts",
    columns: [{ key: "title", label: "Alert" }, { key: "severity", label: "Severity" }, { key: "status", label: "Status" }, { key: "risk_score", label: "Risk" }, { key: "asset", label: "Asset" }, { key: "timestamp", label: "Detected" }],
    empty: "No alerts match these filters. Alerts appear when an implemented detection rule finds supported evidence.",
  },
  incidents: {
    title: "Incidents", eyebrow: "Investigation queue", description: "Correlated alerts grouped for analyst investigation.", endpoint: "/api/v1/incidents",
    columns: [{ key: "title", label: "Incident" }, { key: "severity", label: "Severity" }, { key: "status", label: "Status" }, { key: "risk_score", label: "Risk" }, { key: "assigned_analyst", label: "Assignee" }, { key: "updated_at", label: "Updated" }],
    empty: "No incidents yet. Related detection alerts are grouped into incidents automatically.",
  },
  events: {
    title: "Event explorer", eyebrow: "Normalized telemetry", description: "Search stored events while preserving their source evidence.", endpoint: "/api/v1/events",
    columns: [{ key: "timestamp", label: "Timestamp" }, { key: "hostname", label: "Host" }, { key: "event_type", label: "Event type" }, { key: "username", label: "User" }, { key: "source", label: "Source" }, { key: "severity", label: "Severity" }, { key: "processing_status", label: "Analysis" }],
    empty: "No events match this search. Connect an authorized collector or import clearly labelled demo data from Overview.",
  },
  assets: {
    title: "Asset inventory", eyebrow: "Monitored systems", description: "Track authorized assets, criticality, and collector activity.", endpoint: "/api/v1/assets",
    columns: [{ key: "hostname", label: "Hostname" }, { key: "ip_address", label: "IP address" }, { key: "operating_system", label: "Operating system" }, { key: "criticality", label: "Criticality" }, { key: "monitoring_status", label: "Monitoring" }, { key: "last_seen", label: "Last seen" }],
    empty: "No assets registered. Add an asset to begin tracking an authorized monitored system.",
  },
  detections: {
    title: "Detection rules", eyebrow: "Coverage & logic", description: "Current rules include their evidence thresholds, mappings, and false-positive guidance.", endpoint: "/api/v1/detections",
    columns: [{ key: "rule_id", label: "Rule ID" }, { key: "name", label: "Detection" }, { key: "description", label: "Logic" }, { key: "severity", label: "Severity" }, { key: "confidence", label: "Confidence" }, { key: "threshold", label: "Threshold" }, { key: "time_window_minutes", label: "Window" }, { key: "mitre", label: "MITRE ATT&CK" }, { key: "false_positive_considerations", label: "False positives" }, { key: "investigation_steps", label: "Analyst steps" }, { key: "enabled", label: "State" }],
    empty: "No detection rules are currently available.",
  },
  audit: {
    title: "Audit logs", eyebrow: "Application activity", description: "Append-only records for authentication and analyst actions.", endpoint: "/api/v1/audit",
    columns: [{ key: "timestamp", label: "Timestamp" }, { key: "actor", label: "Actor" }, { key: "action", label: "Action" }, { key: "target_type", label: "Target" }, { key: "target_id", label: "Target ID" }],
    empty: "No audit records match these filters.",
  },
};

function text(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "boolean") return value ? "Enabled" : "Disabled";
  if (Array.isArray(value)) return value.map((item) => {
    if (typeof item === "object" && item !== null) {
      const entry = item as Record<string, unknown>;
      if (entry.technique_id || entry.technique) return [entry.technique_id, entry.technique].filter(Boolean).join(" ");
      return Object.values(entry).join(" ");
    }
    return String(item);
  }).join(" · ") || "—";
  return String(value);
}

function displayValue(key: string, value: unknown): string {
  if (typeof value === "string" && ["timestamp", "last_seen", "updated_at", "created_at"].includes(key)) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
  }
  if (key === "time_window_minutes" && value) return `${value} min`;
  return text(value);
}

function severityClass(value: unknown) {
  const severity = String(value ?? "").toLowerCase();
  if (severity === "critical") return "border-rose-300/20 bg-rose-300/10 text-rose-200";
  if (severity === "high") return "border-orange-300/20 bg-orange-300/10 text-orange-200";
  if (severity === "medium") return "border-amber-300/20 bg-amber-300/10 text-amber-100";
  if (severity === "low") return "border-emerald-300/20 bg-emerald-300/10 text-emerald-200";
  return "border-white/[0.08] bg-white/[0.025] text-slate-400";
}

export function CollectionPage({ kind, initialSearch = "", initialStatus = "" }: { kind: Kind; initialSearch?: string; initialStatus?: string }) {
  const config = configurations[kind];
  const [result, setResult] = useState<PageResult>({ items: [], page: 1, page_size: 25, total: 0 });
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState(initialSearch);
  const [statusFilter, setStatusFilter] = useState(initialStatus);
  const [severityFilter, setSeverityFilter] = useState("");
  const [eventFilters, setEventFilters] = useState({ hostname: "", username: "", event_type: "", source: "", severity: "", processing_status: "", start: "", end: "" });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [writable, setWritable] = useState(false);
  const [canManageDetections, setCanManageDetections] = useState(false);
  const [updatingId, setUpdatingId] = useState("");
  const [showAssetForm, setShowAssetForm] = useState(false);
  const [assetDraft, setAssetDraft] = useState({ hostname: "", ip_address: "", operating_system: "", device_type: "server", environment: "development", criticality: "medium", owner: "" });

  const load = useCallback(async () => {
    const query = new URLSearchParams({ page: String(page), page_size: "25" });
    if (kind === "events" && search.trim()) query.set("search", search.trim());
    if (kind === "events") {
      for (const [key, value] of Object.entries(eventFilters)) {
        if (!value) continue;
        query.set(key, key === "start" || key === "end" ? new Date(value).toISOString() : value);
      }
    }
    if (kind === "assets" && search.trim()) query.set("search", search.trim());
    if (kind === "audit" && search.trim()) query.set("search", search.trim());
    if (kind === "alerts" && statusFilter) query.set("status", statusFilter);
    if (kind === "incidents" && statusFilter) query.set("status", statusFilter);
    if ((kind === "alerts" || kind === "incidents") && severityFilter) query.set("severity", severityFilter);
    try {
      const [records, user] = await Promise.all([
        apiFetch<PageResult | { items: Row[]; total: number }>(`${config.endpoint}?${query}`),
        apiFetch<{ role: string }>("/api/v1/auth/me"),
      ]);
      const normalized = "page" in records ? records : { ...records, page, page_size: 25 };
      setError("");
      setResult(normalized);
      setWritable(user.role !== "readonly");
      setCanManageDetections(user.role === "admin");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load records");
    } finally {
      setLoading(false);
    }
  }, [config.endpoint, eventFilters, kind, page, search, severityFilter, statusFilter]);

  useEffect(() => {
    const timer = window.setTimeout(() => { void load(); }, 0);
    return () => window.clearTimeout(timer);
  }, [load]);

  async function updateStatus(row: Row, nextStatus: string) {
    const idKey = kind === "alerts" ? "alert_id" : "incident_id";
    const id = String(row[idKey] ?? "");
    if (!id) return;
    setUpdatingId(id);
    try {
      const endpoint = kind === "alerts" ? "alerts" : "incidents";
      let closureReason = "";
      if (kind === "incidents" && ["resolved", "closed"].includes(nextStatus)) {
        closureReason = window.prompt("Enter the resolution or closure reason:")?.trim() ?? "";
        if (!closureReason) return;
      }
      const body = kind === "incidents" && closureReason
        ? { status: nextStatus, closure_reason: closureReason, resolution: closureReason }
        : { status: nextStatus };
      await apiFetch(`/api/v1/${endpoint}/${encodeURIComponent(id)}/status`, {
        method: "PATCH",
        body: JSON.stringify(body),
      });
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update status");
    } finally {
      setUpdatingId("");
    }
  }

  async function updateDetectionRule(row: Row) {
    const ruleId = String(row.rule_id ?? "");
    if (!ruleId) return;
    setUpdatingId(ruleId);
    setError("");
    setNotice("");
    try {
      const enabled = !Boolean(row.enabled);
      await apiFetch(`/api/v1/detections/${encodeURIComponent(ruleId)}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled, expected_version: Number(row.config_version ?? 0) }),
      });
      setNotice(`${ruleId} ${enabled ? "enabled" : "disabled"}.`);
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update detection rule");
    } finally {
      setUpdatingId("");
    }
  }

  async function createAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await apiFetch("/api/v1/assets", { method: "POST", body: JSON.stringify(assetDraft) });
      setShowAssetForm(false);
      setAssetDraft({ hostname: "", ip_address: "", operating_system: "", device_type: "server", environment: "development", criticality: "medium", owner: "" });
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not register asset");
    }
  }

  function recordHref(row: Row) {
    if (kind === "alerts") return `/alerts/${encodeURIComponent(String(row.alert_id))}`;
    if (kind === "incidents") return `/incidents/${encodeURIComponent(String(row.incident_id))}`;
    if (kind === "events") return `/events/${encodeURIComponent(String(row.event_id))}`;
    if (kind === "assets") return `/assets/${encodeURIComponent(String(row.asset_id))}`;
    return undefined;
  }

  return (
    <div className="space-y-6">
      <section className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <div className="mb-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-300/75">{config.eyebrow}</div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">{config.title}</h1>
          <p className="mt-1.5 text-sm text-slate-500">{config.description}</p>
        </div>
          <div className="flex gap-2 self-start sm:self-auto">
            {kind === "assets" && writable ? <button onClick={() => setShowAssetForm((visible) => !visible)} className="inline-flex h-9 items-center gap-2 rounded-lg border border-cyan-300/15 bg-cyan-300/[0.07] px-3 text-xs text-cyan-100 hover:bg-cyan-300/[0.12]"><Plus size={13} /> Add asset</button> : null}
          <button onClick={() => { setLoading(true); void load(); }} disabled={loading} className="inline-flex h-9 items-center justify-center gap-2 rounded-lg border border-white/[0.09] bg-white/[0.025] px-3 text-xs text-slate-400 hover:bg-white/[0.06]">
              <RefreshCw size={13} className={loading ? "animate-spin" : ""} /> Refresh
            </button>
          </div>
      </section>

      {notice ? <div role="status" className="rounded-lg border border-cyan-300/15 bg-cyan-300/[0.05] px-4 py-3 text-xs text-cyan-100">{notice}</div> : null}

      {kind === "assets" && showAssetForm ? (
        <form onSubmit={createAsset} className="grid gap-3 rounded-xl border border-cyan-300/15 bg-[#0c1421] p-4 sm:grid-cols-2 xl:grid-cols-4">
          {(["hostname", "ip_address", "operating_system", "device_type", "environment", "owner"] as const).map((field) => (
            <label key={field} className="block"><span className="mb-1.5 block text-[10px] capitalize text-slate-500">{field.replaceAll("_", " ")}{field === "hostname" || field === "operating_system" ? " *" : ""}</span><input required={field === "hostname" || field === "operating_system"} value={assetDraft[field]} onChange={(event) => setAssetDraft((current) => ({ ...current, [field]: event.target.value }))} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-200 outline-none focus:border-cyan-300/30" /></label>
          ))}
          <label><span className="mb-1.5 block text-[10px] text-slate-500">Criticality</span><select value={assetDraft.criticality} onChange={(event) => setAssetDraft((current) => ({ ...current, criticality: event.target.value }))} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-200">{["low", "medium", "high", "critical"].map((item) => <option key={item}>{item}</option>)}</select></label>
          <div className="flex items-end gap-2"><button className="h-9 rounded-lg bg-cyan-300 px-3 text-xs font-semibold text-[#06202a]">Save asset</button><button type="button" onClick={() => setShowAssetForm(false)} className="h-9 rounded-lg border border-white/[0.08] px-3 text-xs text-slate-400">Cancel</button></div>
        </form>
      ) : null}

      <section className="flex flex-col gap-2 rounded-xl border border-white/[0.07] bg-[#0c1421] p-3 sm:flex-row sm:items-center">
        {(kind === "events" || kind === "assets" || kind === "audit") && (
          <form className="flex h-9 min-w-0 flex-1 items-center gap-2 rounded-lg border border-white/[0.07] bg-[#080d16] px-3" onSubmit={(event) => { event.preventDefault(); setPage(1); void load(); }}>
            <Search size={14} className="shrink-0 text-slate-600" />
            <input aria-label={`Search ${config.title.toLowerCase()}`} value={search} onChange={(event) => setSearch(event.target.value)} placeholder={kind === "events" ? "Search host, user, process, or event…" : "Search records…"} className="min-w-0 flex-1 bg-transparent text-xs text-slate-200 outline-none placeholder:text-slate-700" />
          </form>
        )}
        {(kind === "alerts" || kind === "incidents") && (
          <div className="flex flex-wrap gap-2">
            <select aria-label="Filter status" value={statusFilter} onChange={(event) => { setStatusFilter(event.target.value); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] bg-[#080d16] px-3 text-xs text-slate-300 outline-none">
              <option value="">All statuses</option>
              {(kind === "alerts" ? ["new", "acknowledged", "investigating", "resolved", "false_positive"] : ["open", "investigating", "contained", "resolved", "closed"]).map((item) => <option key={item} value={item}>{item.replaceAll("_", " ")}</option>)}
            </select>
            <select aria-label="Filter severity" value={severityFilter} onChange={(event) => { setSeverityFilter(event.target.value); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] bg-[#080d16] px-3 text-xs text-slate-300 outline-none">
              <option value="">All severities</option>{["critical", "high", "medium", "low"].map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </div>
        )}
        <div className="ml-auto whitespace-nowrap px-2 text-[11px] text-slate-600">{loading ? "Loading…" : `${result.total.toLocaleString()} records`}</div>
      </section>

      {kind === "events" ? <section aria-label="Event filters" className="grid gap-2 rounded-xl border border-white/[0.07] bg-[#0c1421] p-3 sm:grid-cols-2 lg:grid-cols-4">
        <input aria-label="Filter hostname" placeholder="Hostname" value={eventFilters.hostname} onChange={(event) => { setEventFilters((current) => ({ ...current, hostname: event.target.value })); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] bg-[#080d16] px-3 text-xs text-slate-300 outline-none placeholder:text-slate-600" />
        <input aria-label="Filter username" placeholder="Username" value={eventFilters.username} onChange={(event) => { setEventFilters((current) => ({ ...current, username: event.target.value })); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] bg-[#080d16] px-3 text-xs text-slate-300 outline-none placeholder:text-slate-600" />
        <input aria-label="Filter event type" placeholder="Event type" value={eventFilters.event_type} onChange={(event) => { setEventFilters((current) => ({ ...current, event_type: event.target.value })); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] bg-[#080d16] px-3 text-xs text-slate-300 outline-none placeholder:text-slate-600" />
        <select aria-label="Filter source" value={eventFilters.source} onChange={(event) => { setEventFilters((current) => ({ ...current, source: event.target.value })); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] bg-[#080d16] px-3 text-xs text-slate-300"><option value="">All sources</option><option value="windows_event">Windows Security</option><option value="sysmon">Sysmon</option><option value="linux_auth">Linux auth</option><option value="json">JSON</option></select>
        <select aria-label="Filter analysis status" value={eventFilters.processing_status} onChange={(event) => { setEventFilters((current) => ({ ...current, processing_status: event.target.value })); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] bg-[#080d16] px-3 text-xs text-slate-300"><option value="">All analysis states</option>{["pending", "processing", "complete", "dead_letter"].map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}</select>
        <select aria-label="Filter event severity" value={eventFilters.severity} onChange={(event) => { setEventFilters((current) => ({ ...current, severity: event.target.value })); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] bg-[#080d16] px-3 text-xs text-slate-300"><option value="">All severities</option>{["critical", "high", "medium", "low"].map((value) => <option key={value}>{value}</option>)}</select>
        <label className="flex h-9 items-center gap-2 rounded-lg border border-white/[0.07] bg-[#080d16] px-2 text-[9px] text-slate-600">From<input aria-label="Filter events from" type="datetime-local" value={eventFilters.start} onChange={(event) => { setEventFilters((current) => ({ ...current, start: event.target.value })); setPage(1); }} className="min-w-0 bg-transparent text-[10px] text-slate-300" /></label>
        <label className="flex h-9 items-center gap-2 rounded-lg border border-white/[0.07] bg-[#080d16] px-2 text-[9px] text-slate-600">To<input aria-label="Filter events to" type="datetime-local" value={eventFilters.end} onChange={(event) => { setEventFilters((current) => ({ ...current, end: event.target.value })); setPage(1); }} className="min-w-0 bg-transparent text-[10px] text-slate-300" /></label>
        <button onClick={() => { setEventFilters({ hostname: "", username: "", event_type: "", source: "", severity: "", processing_status: "", start: "", end: "" }); setSearch(""); setPage(1); }} className="h-9 rounded-lg border border-white/[0.07] px-3 text-xs text-slate-400 hover:bg-white/[0.04]">Clear filters</button>
      </section> : null}

      {error ? <div role="alert" className="rounded-lg border border-rose-400/20 bg-rose-400/[0.06] px-4 py-3 text-xs text-rose-200">{error}</div> : null}

      <div className="overflow-hidden rounded-xl border border-white/[0.07] bg-[#0c1421]">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[850px] border-collapse text-left">
            <thead><tr className="border-b border-white/[0.07] bg-white/[0.015]">
              {config.columns.map((column) => <th key={column.key} className="whitespace-nowrap px-4 py-3 text-[10px] font-semibold uppercase tracking-[0.13em] text-slate-600">{column.label}</th>)}
              {(kind === "alerts" || kind === "incidents") && <th className="px-4 py-3 text-[10px] font-semibold uppercase tracking-[0.13em] text-slate-600">Update</th>}
              {kind === "detections" && <th className="px-4 py-3 text-[10px] font-semibold uppercase tracking-[0.13em] text-slate-600">Control</th>}
              {kind !== "detections" && kind !== "audit" && <th className="w-8 px-2" />}
            </tr></thead>
            <tbody className="divide-y divide-white/[0.045]">
              {result.items.map((row, index) => {
                const href = recordHref(row);
                const idKey = kind === "alerts" ? "alert_id" : kind === "incidents" ? "incident_id" : "rule_id";
                const id = String(row[idKey] ?? index);
                return (
                  <tr key={id} className="group transition hover:bg-white/[0.025]">
                    {config.columns.map((column, columnIndex) => {
                      const value = row[column.key];
                      const isSeverity = column.key === "severity";
                      const isTitle = column.key === "title" || column.key === "name" || column.key === "hostname";
                      return (
                        <td key={column.key} className={`max-w-[280px] px-4 py-3 text-xs ${columnIndex === 0 ? "font-medium text-slate-300" : "text-slate-500"}`}>
                          <span className="flex items-center gap-2">
                            {isSeverity ? <span className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase ${severityClass(value)}`}>{text(value)}</span>
                              : column.key === "status" ? <span className="rounded bg-white/[0.04] px-1.5 py-1 text-[10px] capitalize text-slate-400">{text(value).replaceAll("_", " ")}</span>
                              : column.key === "simulated" && value ? <span className="rounded border border-amber-300/20 bg-amber-300/10 px-1.5 py-0.5 text-[9px] font-bold uppercase text-amber-200">Simulated</span>
                                : null}
                            {kind === "events" && column.key === "event_type" && row.simulated ? <span className="shrink-0 rounded border border-amber-300/20 bg-amber-300/10 px-1.5 py-0.5 text-[8px] font-bold uppercase text-amber-200">Simulated</span> : null}
                            <span className={`truncate ${isTitle ? "text-slate-300" : ""}`} title={text(value)}>{displayValue(column.key, value)}</span>
                          </span>
                          {kind === "alerts" && column.key === "title" && row.contains_simulated_data ? <span className="mt-1 block text-[9px] font-semibold uppercase tracking-wide text-amber-200">{row.simulated ? "Simulated" : "Contains simulated data"}</span> : null}
                          {kind === "incidents" && column.key === "title" && row.contains_simulated_data ? <span className="mt-1 block text-[9px] font-semibold uppercase tracking-wide text-amber-200">{row.simulated ? "Simulated" : "Contains simulated data"}</span> : null}
                        </td>
                      );
                    })}
                    {(kind === "alerts" || kind === "incidents") && (
                      <td className="px-4 py-2">
                        {writable ? (
                          <select aria-label={`Update ${String(row.title ?? "record")} status`} disabled={updatingId === id} value={String(row.status ?? "")} onChange={(event) => void updateStatus(row, event.target.value)} className="h-8 rounded-md border border-white/[0.08] bg-[#080d16] px-2 text-[10px] capitalize text-slate-400 outline-none disabled:opacity-50">
                            {(kind === "alerts" ? ["new", "acknowledged", "investigating", "resolved", "false_positive"] : ["open", "investigating", "contained", "resolved", "closed"]).map((item) => <option key={item} value={item}>{item.replaceAll("_", " ")}</option>)}
                          </select>
                        ) : <span className="text-[10px] text-slate-700">Read only</span>}
                      </td>
                    )}
                    {kind === "detections" && (
                      <td className="px-4 py-2">
                        {canManageDetections ? (
                          <button
                            type="button"
                            disabled={updatingId === id}
                            onClick={() => void updateDetectionRule(row)}
                            className={`h-8 rounded-md border px-2.5 text-[10px] disabled:opacity-50 ${row.enabled ? "border-emerald-300/15 text-emerald-200 hover:bg-rose-300/[0.05]" : "border-white/[0.08] text-slate-500 hover:bg-emerald-300/[0.05]"}`}
                          >
                            {updatingId === id ? "Saving…" : row.enabled ? "Disable" : "Enable"}
                          </button>
                        ) : <span className="text-[10px] text-slate-700">Admin only</span>}
                      </td>
                    )}
                    {href ? <td className="px-2"><Link href={href} aria-label={`Open ${config.title} record`} className="flex h-7 w-7 items-center justify-center rounded text-slate-700 transition group-hover:bg-white/[0.05] group-hover:text-slate-300"><ArrowUpRight size={13} /></Link></td> : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {!loading && result.items.length === 0 ? <div className="flex min-h-48 flex-col items-center justify-center px-6 text-center"><span className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-white/[0.06] bg-white/[0.02] text-slate-600"><ArrowDown size={16} /></span><p className="max-w-md text-xs leading-5 text-slate-500">{config.empty}</p></div> : null}
        <div className="flex items-center justify-between border-t border-white/[0.06] px-4 py-3 text-[10px] text-slate-600">
          <span>Page {page} of {Math.max(1, Math.ceil(result.total / 25))}</span>
          <span className="flex gap-2">
            <button disabled={page <= 1 || loading} onClick={() => setPage((current) => current - 1)} className="rounded border border-white/[0.08] px-2.5 py-1.5 disabled:opacity-30">Previous</button>
            <button disabled={page >= Math.ceil(result.total / 25) || loading} onClick={() => setPage((current) => current + 1)} className="rounded border border-white/[0.08] px-2.5 py-1.5 disabled:opacity-30">Next</button>
          </span>
        </div>
      </div>
    </div>
  );
}
