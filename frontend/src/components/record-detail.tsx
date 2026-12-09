"use client";

import { ArrowLeft, Check, Clock3, LoaderCircle, RotateCcw, Save, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { FormEvent, useCallback, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

type RecordObject = Record<string, unknown>;
type Section = "alerts" | "incidents" | "events" | "assets";

function pretty(value: unknown) {
  return JSON.stringify(value ?? {}, null, 2);
}

function valueText(value: unknown) {
  if (value === null || value === undefined || value === "") return "—";
  if (Array.isArray(value)) return value.join(", ") || "—";
  return String(value);
}

function dateText(value: unknown) {
  if (typeof value !== "string") return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function RecordDetail({ section, recordId }: { section: Section; recordId: string }) {
  const router = useRouter();
  const [record, setRecord] = useState<RecordObject | null>(null);
  const [userRole, setUserRole] = useState("readonly");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState("");
  const [assignee, setAssignee] = useState("");
  const [assistantEnabled, setAssistantEnabled] = useState(false);
  const [assistantTask, setAssistantTask] = useState("summary");
  const [assistantBusy, setAssistantBusy] = useState(false);
  const [assistantText, setAssistantText] = useState("");
  const [assistantError, setAssistantError] = useState("");
  const [assetDraft, setAssetDraft] = useState({ hostname: "", ip_address: "", operating_system: "", device_type: "server", environment: "unknown", criticality: "medium", owner: "", monitoring_status: "unknown" });
  const writable = userRole !== "readonly";

  const load = useCallback(async () => {
    try {
      const [item, user] = await Promise.all([
        apiFetch<RecordObject>(`/api/v1/${section}/${encodeURIComponent(recordId)}`),
        apiFetch<{ role: string }>("/api/v1/auth/me"),
      ]);
      setError("");
      setRecord(item);
      setUserRole(user.role);
      setAssignee(String(item.assigned_analyst ?? ""));
      setAssetDraft({
        hostname: String(item.hostname ?? ""), ip_address: String(item.ip_address ?? ""),
        operating_system: String(item.operating_system ?? ""), device_type: String(item.device_type ?? "server"),
        environment: String(item.environment ?? "unknown"), criticality: String(item.criticality ?? "medium"),
        owner: String(item.owner ?? ""), monitoring_status: String(item.monitoring_status ?? "unknown"),
      });
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load record");
    } finally {
      setLoading(false);
    }
  }, [recordId, section]);

  useEffect(() => { const timer = window.setTimeout(() => { void load(); }, 0); return () => window.clearTimeout(timer); }, [load]);

  useEffect(() => {
    if (section !== "incidents") return;
    let active = true;
    void apiFetch<{ enabled: boolean }>("/api/v1/assistant/status")
      .then((status) => { if (active) setAssistantEnabled(status.enabled); })
      .catch(() => { if (active) setAssistantEnabled(false); });
    return () => { active = false; };
  }, [section]);

  async function requestAssistant() {
    setAssistantBusy(true); setAssistantError(""); setAssistantText("");
    try {
      const result = await apiFetch<{ advisory: string }>(`/api/v1/assistant/incidents/${encodeURIComponent(recordId)}`, {
        method: "POST", body: JSON.stringify({ task: assistantTask }),
      });
      setAssistantText(result.advisory);
    } catch (reason) {
      setAssistantError(reason instanceof Error ? reason.message : "Assistant request failed");
    } finally { setAssistantBusy(false); }
  }

  async function saveAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setSaving(true); setError("");
    try {
      await apiFetch(`/api/v1/assets/${encodeURIComponent(recordId)}`, {
        method: "PUT", body: JSON.stringify({ ...assetDraft, ip_address: assetDraft.ip_address || null, owner: assetDraft.owner || null }),
      });
      await load();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Asset update failed"); }
    finally { setSaving(false); }
  }

  async function deleteAsset() {
    if (!window.confirm(`Delete asset ${assetDraft.hostname}? Collected event evidence will be retained.`)) return;
    setSaving(true); setError("");
    try {
      await apiFetch(`/api/v1/assets/${encodeURIComponent(recordId)}`, { method: "DELETE" });
      router.push("/assets");
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Asset deletion failed"); }
    finally { setSaving(false); }
  }

  async function changeStatus(status: string) {
    if (!record) return;
    const endpoint = section === "alerts" ? "alerts" : "incidents";
    const body: Record<string, string> = { status };
    if (section === "incidents" && ["resolved", "closed"].includes(status)) {
      const resolution = window.prompt("Enter the resolution or closure reason:");
      if (!resolution?.trim()) return;
      body.closure_reason = resolution.trim();
      body.resolution = resolution.trim();
    }
    setSaving(true);
    try {
      await apiFetch(`/api/v1/${endpoint}/${encodeURIComponent(recordId)}/status`, {
        method: "PATCH", body: JSON.stringify(body),
      });
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Status update failed");
    } finally { setSaving(false); }
  }

  async function retryEvent() {
    setSaving(true);
    setError("");
    setNotice("");
    try {
      await apiFetch(`/api/v1/events/${encodeURIComponent(recordId)}/retry`, { method: "POST" });
      setNotice("Event queued for another analysis attempt.");
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not queue event retry");
    } finally {
      setSaving(false);
    }
  }

  async function saveAssignment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const endpoint = section === "alerts" ? "alerts" : "incidents";
    setSaving(true);
    try {
      await apiFetch(`/api/v1/${endpoint}/${encodeURIComponent(recordId)}/assignment`, {
        method: "PATCH", body: JSON.stringify({ assigned_analyst: assignee.trim() || null }),
      });
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Assignment update failed");
    } finally { setSaving(false); }
  }

  async function addNote(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!note.trim()) return;
    setSaving(true);
    try {
      await apiFetch(`/api/v1/incidents/${encodeURIComponent(recordId)}/notes`, {
        method: "POST", body: JSON.stringify({ content: note.trim() }),
      });
      setNote("");
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not add note");
    } finally { setSaving(false); }
  }

  if (loading) return <div className="flex min-h-64 items-center justify-center text-sm text-slate-500"><LoaderCircle size={16} className="mr-2 animate-spin" />Loading record…</div>;
  if (error && !record) return <div role="alert" className="rounded-xl border border-rose-400/20 bg-rose-400/[0.06] p-5 text-sm text-rose-200">{error}</div>;
  if (!record) return null;

  const title = String(record.title ?? record.hostname ?? record.event_type ?? "Record details");
  const id = String(record[section === "alerts" ? "alert_id" : section === "incidents" ? "incident_id" : section === "events" ? "event_id" : "asset_id"] ?? recordId);
  const statusValues = section === "alerts" ? ["new", "acknowledged", "investigating", "resolved", "false_positive"] : ["open", "investigating", "contained", "resolved", "closed"];

  return (
    <div className="space-y-5">
      <div><Link href={`/${section}`} className="mb-4 inline-flex items-center gap-1.5 text-[11px] text-slate-500 hover:text-cyan-200"><ArrowLeft size={13} /> Back to {section}</Link>
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
          <div><p className="mb-1 text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-300/75">{section} detail</p><h1 className="text-xl font-semibold text-slate-100 sm:text-2xl">{title}</h1><p className="mt-1 break-all font-mono text-[10px] text-slate-600">{id}</p></div>
          <div className="flex items-center gap-2">
            {record.severity ? <span className="rounded border border-rose-300/15 bg-rose-300/[0.08] px-2 py-1 text-[10px] font-semibold uppercase text-rose-200">{String(record.severity)}</span> : null}
            {record.simulated ? <span className="rounded border border-amber-300/20 bg-amber-300/10 px-2 py-1 text-[10px] font-semibold uppercase text-amber-200">Simulated</span> : record.contains_simulated_data ? <span className="rounded border border-amber-300/20 bg-amber-300/10 px-2 py-1 text-[10px] font-semibold uppercase text-amber-200">Contains simulated data</span> : null}
            {record.status ? <span className="rounded border border-white/[0.08] bg-white/[0.03] px-2 py-1 text-[10px] capitalize text-slate-400">{String(record.status).replaceAll("_", " ")}</span> : null}
          </div>
        </div>
      </div>

      {error ? <div role="alert" className="rounded-lg border border-rose-400/20 bg-rose-400/[0.06] px-4 py-3 text-xs text-rose-200">{error}</div> : null}
      {notice ? <div role="status" className="rounded-lg border border-cyan-300/15 bg-cyan-300/[0.05] px-4 py-3 text-xs text-cyan-100">{notice}</div> : null}

      {(section === "alerts" || section === "incidents") && writable ? (
        <section className="grid gap-3 rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:grid-cols-2">
          <label className="block"><span className="mb-1.5 block text-[10px] font-semibold uppercase tracking-wider text-slate-600">Workflow status</span>
            <select disabled={saving} value={String(record.status)} onChange={(event) => void changeStatus(event.target.value)} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs capitalize text-slate-300 outline-none">
              {statusValues.map((item) => <option key={item} value={item}>{item.replaceAll("_", " ")}</option>)}
            </select>
          </label>
          <form onSubmit={saveAssignment}><span className="mb-1.5 block text-[10px] font-semibold uppercase tracking-wider text-slate-600">Assigned analyst</span>
            <div className="flex gap-2"><input value={assignee} onChange={(event) => setAssignee(event.target.value)} placeholder="username or blank" className="h-9 min-w-0 flex-1 rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs outline-none placeholder:text-slate-700 focus:border-cyan-300/30" /><button disabled={saving} className="flex h-9 items-center gap-1.5 rounded-lg border border-white/[0.08] px-3 text-[10px] text-slate-300 hover:bg-white/[0.05]"><Save size={12} /> Save</button></div>
          </form>
        </section>
      ) : null}

      {section === "incidents" ? (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1.3fr)_minmax(300px,0.7fr)]">
          <section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:p-5">
            <div className="mb-4 flex items-center gap-2"><Clock3 size={15} className="text-cyan-300" /><h2 className="text-sm font-semibold text-slate-200">Investigation timeline</h2></div>
            <div className="space-y-0">
              {((record.timeline as RecordObject[]) ?? []).length ? (record.timeline as RecordObject[]).map((item) => (
                <div key={String(item.id)} className="relative flex gap-3 border-l border-white/[0.08] pb-5 pl-4 last:border-transparent last:pb-0">
                  <span className="absolute -left-[4px] top-1 h-2 w-2 rounded-full bg-cyan-300/70" />
                  <div><p className="text-xs leading-5 text-slate-300">{valueText(item.summary)}</p><p className="mt-1 text-[10px] text-slate-600">{dateText(item.timestamp)}{item.analyst ? ` · ${String(item.analyst)}` : ""}</p>{item.alert_id ? <Link href={`/alerts/${encodeURIComponent(String(item.alert_id))}`} className="mt-1 inline-block text-[10px] text-cyan-300">Open related alert</Link> : null}</div>
                </div>
              )) : <p className="text-xs text-slate-600">No timeline entries recorded.</p>}
            </div>
            {writable ? <form onSubmit={addNote} className="mt-6 border-t border-white/[0.06] pt-4"><label className="mb-2 block text-[10px] font-semibold uppercase tracking-wider text-slate-600">Add investigation note</label><textarea value={note} onChange={(event) => setNote(event.target.value)} maxLength={5000} rows={3} placeholder="Record observed facts, questions, and actions…" className="w-full resize-y rounded-lg border border-white/[0.08] bg-[#080d16] p-3 text-xs text-slate-200 outline-none placeholder:text-slate-700 focus:border-cyan-300/30" /><div className="mt-2 flex justify-end"><button disabled={saving || !note.trim()} className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-300 px-3 py-2 text-[10px] font-semibold text-[#06202a] disabled:opacity-40"><Check size={12} /> Add note</button></div></form> : null}
          </section>
          <div className="space-y-4">
            <section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4"><h2 className="mb-3 text-sm font-semibold text-slate-200">Incident context</h2><dl className="space-y-3 text-xs">{[["Description", record.description], ["Affected assets", record.affected_assets], ["Affected users", record.affected_users], ["Risk score", record.risk_score], ["Created", dateText(record.created_at)], ["Updated", dateText(record.updated_at)], ["Resolution", record.resolution ?? record.closure_reason]].map(([label, value]) => <div key={String(label)}><dt className="mb-1 text-[10px] text-slate-600">{String(label)}</dt><dd className="break-words leading-5 text-slate-400">{valueText(value)}</dd></div>)}</dl></section>
            <section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4"><h2 className="mb-3 text-sm font-semibold text-slate-200">Related alerts</h2><div className="space-y-2">{((record.alerts as RecordObject[]) ?? []).length ? (record.alerts as RecordObject[]).map((alert) => <Link key={String(alert.alert_id)} href={`/alerts/${encodeURIComponent(String(alert.alert_id))}`} className="block rounded-lg border border-white/[0.06] p-3 hover:bg-white/[0.03]"><span className="block text-xs text-slate-300">{valueText(alert.title)}</span><span className="mt-1 block text-[10px] capitalize text-slate-600">{valueText(alert.severity)} · {valueText(alert.status)}</span></Link>) : <p className="text-xs text-slate-600">No linked alerts.</p>}</div></section>
            {assistantEnabled && writable ? <section className="rounded-xl border border-violet-300/15 bg-violet-300/[0.035] p-4"><h2 className="text-sm font-semibold text-slate-200">Investigation assistant</h2><p className="mt-1 text-[10px] leading-4 text-slate-500">Optional external AI. Raw logs, notes, usernames, hostnames, and IP addresses are excluded from the request.</p><div className="mt-3 flex gap-2"><select aria-label="Assistant task" value={assistantTask} onChange={(event) => setAssistantTask(event.target.value)} className="h-9 min-w-0 flex-1 rounded-lg border border-white/[0.08] bg-[#080d16] px-2 text-[10px] text-slate-300"><option value="summary">Summarize incident</option><option value="investigation_steps">Suggest investigation steps</option><option value="report_draft">Draft report summary</option><option value="mitre_explanation">Explain MITRE mapping</option></select><button disabled={assistantBusy} onClick={() => void requestAssistant()} className="h-9 rounded-lg bg-violet-300 px-3 text-[10px] font-semibold text-[#170b24] disabled:opacity-50">{assistantBusy ? "Working…" : "Ask"}</button></div>{assistantError ? <p role="alert" className="mt-3 text-[10px] text-rose-200">{assistantError}</p> : null}{assistantText ? <div className="mt-3 whitespace-pre-wrap rounded-lg border border-white/[0.06] bg-[#080d16] p-3 text-xs leading-5 text-slate-300">{assistantText}<p className="mt-3 border-t border-white/[0.06] pt-2 text-[9px] text-amber-200/70">Advisory only. Verify statements against recorded evidence.</p></div> : null}</section> : null}
          </div>
        </div>
      ) : section === "events" ? (
        <div className="grid gap-4 xl:grid-cols-2"><section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4"><div className="mb-3 flex items-center justify-between"><h2 className="text-sm font-semibold text-slate-200">Normalized event</h2>{userRole === "admin" && record.processing_status === "dead_letter" ? <button onClick={() => void retryEvent()} disabled={saving} className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-cyan-300/20 px-2.5 text-[10px] text-cyan-100 hover:bg-cyan-300/[0.06] disabled:opacity-50"><RotateCcw size={12} />{saving ? "Queueing…" : "Retry analysis"}</button> : null}</div><dl className="space-y-3">{["timestamp", "hostname", "host_id", "username", "source", "category", "event_type", "source_ip", "destination_ip", "process_name", "severity", "tags", "simulated", "processing_status", "processing_attempts", "processed_at", "processing_error"].map((key) => <div key={key} className="grid grid-cols-[120px_1fr] gap-3 text-xs"><dt className="text-slate-600">{key.replaceAll("_", " ")}</dt><dd className="break-all text-slate-300">{key === "timestamp" || key === "processed_at" ? dateText(record[key]) : valueText(record[key])}</dd></div>)}</dl></section><section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4"><h2 className="mb-3 text-sm font-semibold text-slate-200">Original source evidence</h2><pre className="max-h-[520px] overflow-auto rounded-lg border border-white/[0.05] bg-[#080d16] p-3 text-[10px] leading-5 text-slate-400">{pretty(record.raw_event)}</pre></section></div>
      ) : section === "alerts" ? (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(280px,0.75fr)]"><div className="space-y-4"><section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4 sm:p-5"><div className="mb-4 flex items-center gap-2"><ShieldAlert size={15} className="text-rose-300" /><h2 className="text-sm font-semibold text-slate-200">Detection assessment</h2></div><p className="text-xs leading-6 text-slate-400">{valueText(record.description)}</p><dl className="mt-5 grid gap-4 border-t border-white/[0.06] pt-4 sm:grid-cols-3">{[["Rule", record.rule_id], ["Confidence", typeof record.confidence === "number" ? `${record.confidence}%` : record.confidence], ["Risk score", record.risk_score], ["Asset", record.asset], ["User", record.username], ["Detected", dateText(record.timestamp)]].map(([label, value]) => <div key={String(label)}><dt className="text-[10px] text-slate-600">{String(label)}</dt><dd className="mt-1 text-xs text-slate-300">{valueText(value)}</dd></div>)}</dl></section><section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4"><h2 className="mb-3 text-sm font-semibold text-slate-200">Evidence</h2>{((record.evidence as RecordObject[]) ?? []).map((item, index) => <div key={index} className="mb-3 rounded-lg border border-white/[0.05] p-3"><p className="text-xs text-slate-400">{valueText(item.note)}</p><p className="mt-2 text-[10px] text-slate-600">Event IDs: {valueText(item.event_ids)}</p></div>)}{((record.events as RecordObject[]) ?? []).map((event) => <Link key={String(event.event_id)} href={`/events/${encodeURIComponent(String(event.event_id))}`} className="flex items-center justify-between border-t border-white/[0.05] py-3 text-xs text-slate-400 hover:text-cyan-200"><span>{dateText(event.timestamp)} · {valueText(event.event_type)}</span><span>{valueText(event.hostname)}</span></Link>)}</section></div><section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4"><h2 className="mb-4 text-sm font-semibold text-slate-200">Risk breakdown</h2><div className="mb-3 text-4xl font-semibold text-slate-100">{valueText(record.risk_score)}<span className="ml-2 text-xs font-normal text-slate-600">/ 100</span></div><p className="mb-4 text-xs capitalize text-slate-500">{valueText(record.risk_level)} risk · explainable score</p><pre className="overflow-auto rounded-lg border border-white/[0.05] bg-[#080d16] p-3 text-[10px] leading-5 text-slate-500">{pretty(record.score_explanation)}</pre><h3 className="mb-2 mt-5 text-[10px] font-semibold uppercase tracking-wider text-slate-600">MITRE ATT&amp;CK</h3>{((record.mitre as RecordObject[]) ?? []).map((mapping, index) => <div key={index} className="rounded-lg border border-white/[0.05] p-3"><p className="text-xs text-slate-300">{valueText(mapping.technique)}</p><p className="mt-1 text-[10px] text-slate-600">{valueText(mapping.tactic)} · {valueText(mapping.technique_id)}</p></div>)}</section></div>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)]"><section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4"><h2 className="mb-4 text-sm font-semibold text-slate-200">Asset details</h2>{writable ? <form onSubmit={saveAsset} className="space-y-3">{(["hostname", "ip_address", "operating_system", "device_type", "environment", "owner"] as const).map((field) => <label key={field} className="block"><span className="mb-1 block text-[10px] capitalize text-slate-600">{field.replaceAll("_", " ")}</span><input required={field === "hostname" || field === "operating_system"} value={assetDraft[field]} onChange={(event) => setAssetDraft((current) => ({ ...current, [field]: event.target.value }))} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-300" /></label>)}<div className="grid grid-cols-2 gap-2"><label><span className="mb-1 block text-[10px] text-slate-600">Criticality</span><select value={assetDraft.criticality} onChange={(event) => setAssetDraft((current) => ({ ...current, criticality: event.target.value }))} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-2 text-xs text-slate-300">{["low", "medium", "high", "critical"].map((value) => <option key={value}>{value}</option>)}</select></label><label><span className="mb-1 block text-[10px] text-slate-600">Monitoring</span><select value={assetDraft.monitoring_status} onChange={(event) => setAssetDraft((current) => ({ ...current, monitoring_status: event.target.value }))} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-2 text-xs text-slate-300">{["active", "inactive", "unknown"].map((value) => <option key={value}>{value}</option>)}</select></label></div><div className="flex gap-2"><button disabled={saving} className="h-9 rounded-lg bg-cyan-300 px-3 text-xs font-semibold text-[#06202a] disabled:opacity-50">Save changes</button>{userRole === "admin" ? <button type="button" disabled={saving} onClick={() => void deleteAsset()} className="h-9 rounded-lg border border-rose-300/15 px-3 text-xs text-rose-200 disabled:opacity-50">Delete asset</button> : null}</div></form> : <dl className="space-y-3 text-xs">{["hostname", "ip_address", "operating_system", "device_type", "environment", "criticality", "owner", "monitoring_status", "last_seen"].map((key) => <div key={key} className="grid grid-cols-[140px_1fr] gap-3"><dt className="text-slate-600">{key.replaceAll("_", " ")}</dt><dd className="text-slate-300">{key === "last_seen" ? dateText(record[key]) : valueText(record[key])}</dd></div>)}</dl>}</section><section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-4"><h2 className="mb-3 text-sm font-semibold text-slate-200">Recent event history</h2>{((record.recent_events as RecordObject[]) ?? []).length ? (record.recent_events as RecordObject[]).map((event) => <Link key={String(event.event_id)} href={`/events/${encodeURIComponent(String(event.event_id))}`} className="flex items-center justify-between gap-4 border-b border-white/[0.045] py-3 text-xs last:border-0"><span className="truncate text-slate-300">{valueText(event.event_type)}</span><span className="shrink-0 text-slate-600">{dateText(event.timestamp)}</span></Link>) : <p className="py-8 text-center text-xs text-slate-600">No events recorded for this asset.</p>}</section></div>
      )}
    </div>
  );
}
