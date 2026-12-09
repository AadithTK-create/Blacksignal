"use client";

import { AlertCircle, Download, ExternalLink, Fingerprint, KeyRound, LoaderCircle, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { FormEvent, useCallback, useEffect, useState } from "react";
import { API_BASE, apiFetch } from "@/lib/api";

type IndicatorResult = {
  indicator_type: string;
  value: string;
  found: boolean;
  assessment: string;
  source: string;
  confidence: number;
  notes?: string;
  external_lookup_performed: boolean;
  limitation: string;
};

export function ThreatIntelPage() {
  const [type, setType] = useState("ip");
  const [value, setValue] = useState("");
  const [result, setResult] = useState<IndicatorResult | null>(null);
  const [assessment, setAssessment] = useState("suspicious");
  const [source, setSource] = useState("Analyst supplied");
  const [confidence, setConfidence] = useState("50");
  const [notes, setNotes] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function lookup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true); setError(""); setResult(null); setNotice("");
    try {
      const query = new URLSearchParams({ indicator_type: type, value: value.trim() });
      setResult(await apiFetch<IndicatorResult>(`/api/v1/threat-intelligence/lookup?${query}`));
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Lookup failed"); }
    finally { setLoading(false); }
  }

  async function cacheAssessment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setLoading(true); setError(""); setNotice("");
    try {
      const record = await apiFetch<IndicatorResult>("/api/v1/threat-intelligence/cache", {
        method: "POST",
        body: JSON.stringify({ indicator_type: type, value, assessment, source, confidence: Number(confidence), notes: notes || null }),
      });
      setResult({ ...record, found: true, external_lookup_performed: false, limitation: "Analyst-supplied local cache entry." });
      setNotice("Assessment saved to BLACKSIGNAL’s local cache.");
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not save assessment"); }
    finally { setLoading(false); }
  }

  return (
    <div className="space-y-6">
      <header><p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-300/75">Local enrichment</p><h1 className="text-2xl font-semibold text-slate-100">Threat intelligence</h1><p className="mt-1.5 text-sm text-slate-500">Check and manage a local indicator cache. Queries never send internal indicators to external providers.</p></header>
      <div className="rounded-xl border border-cyan-300/10 bg-cyan-300/[0.035] p-4 text-xs leading-5 text-slate-400">Local-only mode is active. A cache miss means <strong className="font-medium text-slate-200">unknown</strong>, not safe. External enrichment is not configured.</div>
      {error ? <div role="alert" className="rounded-lg border border-rose-400/20 bg-rose-400/[0.06] p-3 text-xs text-rose-200">{error}</div> : null}
      {notice ? <div role="status" className="rounded-lg border border-emerald-300/15 bg-emerald-300/[0.05] p-3 text-xs text-emerald-100">{notice}</div> : null}
      <div className="grid gap-4 xl:grid-cols-2">
        <section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-5">
          <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-200"><Fingerprint size={15} className="text-cyan-300" />Indicator lookup</h2>
          <form onSubmit={lookup} className="space-y-3">
            <label className="block"><span className="mb-1.5 block text-[10px] text-slate-500">Indicator type</span><select value={type} onChange={(event) => setType(event.target.value)} className="h-10 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-300"><option value="ip">IP address</option><option value="domain">Domain</option><option value="hash">File hash</option></select></label>
            <label className="block"><span className="mb-1.5 block text-[10px] text-slate-500">Value</span><input required value={value} onChange={(event) => setValue(event.target.value)} placeholder={type === "ip" ? "198.51.100.12" : type === "domain" ? "example.org" : "SHA-256 / SHA-1 / MD5"} className="h-10 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-200 outline-none placeholder:text-slate-700 focus:border-cyan-300/30" /></label>
            <button disabled={loading || !value.trim()} className="flex h-9 items-center gap-2 rounded-lg bg-cyan-300 px-3 text-xs font-semibold text-[#06202a] disabled:opacity-50">{loading ? <LoaderCircle size={13} className="animate-spin" /> : <ExternalLink size={13} />} Check local cache</button>
          </form>
          {result ? <div className="mt-5 rounded-lg border border-white/[0.07] bg-[#080d16] p-4"><div className="flex items-start justify-between gap-3"><div><p className="font-mono text-xs text-slate-200">{result.value}</p><p className="mt-1 text-[10px] text-slate-600">{result.indicator_type} · {result.source}</p></div><span className={`rounded border px-2 py-1 text-[9px] font-semibold uppercase ${result.assessment === "suspicious" ? "border-amber-300/20 bg-amber-300/10 text-amber-100" : result.assessment === "benign" ? "border-emerald-300/20 bg-emerald-300/10 text-emerald-100" : "border-slate-300/10 bg-slate-300/[0.05] text-slate-400"}`}>{result.assessment}</span></div><p className="mt-3 flex items-start gap-2 text-[10px] leading-4 text-slate-500"><AlertCircle size={12} className="mt-0.5 shrink-0" />{result.limitation}</p></div> : null}
        </section>

        <section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-5">
          <h2 className="mb-1 text-sm font-semibold text-slate-200">Save analyst assessment</h2><p className="mb-4 text-[11px] text-slate-600">Store a sourced, confidence-rated assessment in the local cache.</p>
          <form onSubmit={cacheAssessment} className="space-y-3">
            <div className="grid grid-cols-2 gap-3"><label><span className="mb-1.5 block text-[10px] text-slate-500">Assessment</span><select value={assessment} onChange={(event) => setAssessment(event.target.value)} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-2 text-xs text-slate-300"><option value="suspicious">Suspicious</option><option value="benign">Benign</option></select></label><label><span className="mb-1.5 block text-[10px] text-slate-500">Confidence (0–100)</span><input type="number" min="0" max="100" value={confidence} onChange={(event) => setConfidence(event.target.value)} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-2 text-xs text-slate-300" /></label></div>
            <label className="block"><span className="mb-1.5 block text-[10px] text-slate-500">Source</span><input required value={source} onChange={(event) => setSource(event.target.value)} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-300" /></label>
            <label className="block"><span className="mb-1.5 block text-[10px] text-slate-500">Notes</span><textarea value={notes} onChange={(event) => setNotes(event.target.value)} maxLength={1000} rows={3} className="w-full rounded-lg border border-white/[0.08] bg-[#080d16] p-3 text-xs text-slate-300 outline-none" /></label>
            <button disabled={loading || !value.trim()} className="flex h-9 items-center gap-2 rounded-lg border border-white/[0.09] px-3 text-xs text-slate-300 hover:bg-white/[0.04] disabled:opacity-50"><Plus size={13} /> Save local assessment</button>
          </form>
        </section>
      </div>
    </div>
  );
}

type ReportIncident = { incident_id: string; title: string; severity: string; status: string; risk_score: number; updated_at: string; simulated?: boolean; contains_simulated_data?: boolean };

export function ReportsPage() {
  const [items, setItems] = useState<ReportIncident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [downloading, setDownloading] = useState("");

  const load = useCallback(async () => {
    try {
      const result = await apiFetch<{ items: ReportIncident[] }>("/api/v1/reports/incidents");
      setError("");
      setItems(result.items);
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not load incidents"); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { const timer = window.setTimeout(() => { void load(); }, 0); return () => window.clearTimeout(timer); }, [load]);

  async function download(item: ReportIncident) {
    setDownloading(item.incident_id); setError("");
    try {
      const response = await fetch(`${API_BASE}/api/v1/reports/incidents/${encodeURIComponent(item.incident_id)}.pdf`, { credentials: "include", cache: "no-store" });
      if (!response.ok) throw new Error(response.status === 403 ? "Only administrators and analysts can generate reports." : "Report generation failed.");
      const file = await response.blob();
      const url = URL.createObjectURL(file);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `blacksignal-incident-${item.incident_id.slice(0, 12)}.pdf`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Download failed"); }
    finally { setDownloading(""); }
  }

  return (
    <div className="space-y-6">
      <header><p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-300/75">Incident reporting</p><h1 className="text-2xl font-semibold text-slate-100">Reports</h1><p className="mt-1.5 text-sm text-slate-500">Generate a PDF report from the incident’s persisted timeline, alerts, and evidence.</p></header>
      {error ? <div role="alert" className="rounded-lg border border-rose-400/20 bg-rose-400/[0.06] p-3 text-xs text-rose-200">{error}</div> : null}
      <section className="overflow-hidden rounded-xl border border-white/[0.07] bg-[#0c1421]">
        <div className="border-b border-white/[0.06] px-4 py-4"><h2 className="text-sm font-semibold text-slate-200">Available incident reports</h2><p className="mt-1 text-[11px] text-slate-600">PDF generation is on demand and records the analyst in the audit log.</p></div>
        {loading ? <div className="flex h-36 items-center justify-center text-xs text-slate-500"><LoaderCircle size={14} className="mr-2 animate-spin" />Loading incidents…</div> : items.length ? <div className="divide-y divide-white/[0.045]">{items.map((item) => { const hasSimulated = item.contains_simulated_data ?? item.simulated ?? false; return <div key={item.incident_id} className="flex items-center gap-3 px-4 py-3.5 sm:px-5"><span className="min-w-0 flex-1"><span className="block truncate text-xs font-medium text-slate-300">{item.title}</span><span className="mt-1 block text-[10px] capitalize text-slate-600">{item.severity} · {item.status} · risk {item.risk_score}{hasSimulated ? ` · ${item.simulated ? "simulated" : "contains simulated data"}` : ""}</span></span>{hasSimulated ? <span className="rounded border border-amber-300/20 bg-amber-300/10 px-1.5 py-1 text-[9px] font-semibold uppercase text-amber-200">{item.simulated ? "Simulated" : "Contains simulated data"}</span> : null}<button onClick={() => void download(item)} disabled={!!downloading} className="flex h-8 shrink-0 items-center gap-1.5 rounded-lg border border-white/[0.08] px-2.5 text-[10px] text-slate-300 hover:bg-white/[0.04] disabled:opacity-50">{downloading === item.incident_id ? <LoaderCircle size={12} className="animate-spin" /> : <Download size={12} />} PDF</button></div>; })}</div> : <div className="flex h-40 items-center justify-center px-5 text-center text-xs text-slate-600">No incidents are available to report.</div>}
      </section>
    </div>
  );
}

type UserRow = { id: string; username: string; email?: string | null; role: string; active: boolean; created_at: string; last_login?: string };
type CollectorCredentialRow = { credential_id: string; label: string; active: boolean; created_at: string; last_used_at?: string | null; previous_valid_until?: string | null; revoked_at?: string | null };

export function SettingsPage() {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [credentials, setCredentials] = useState<CollectorCredentialRow[]>([]);
  const [isAdmin, setIsAdmin] = useState(false);
  const [currentUserId, setCurrentUserId] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("analyst");
  const [credentialLabel, setCredentialLabel] = useState("");
  const [issuedCredential, setIssuedCredential] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const me = await apiFetch<{ id: string; role: string }>("/api/v1/auth/me");
      setError("");
      setIsAdmin(me.role === "admin");
      setCurrentUserId(me.id);
      if (me.role === "admin") {
        const [accountList, credentialList] = await Promise.all([
          apiFetch<{ items: UserRow[] }>("/api/v1/auth/users"),
          apiFetch<{ items: CollectorCredentialRow[] }>("/api/v1/collector-credentials"),
        ]);
        setUsers(accountList.items);
        setCredentials(credentialList.items);
      }
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not load settings"); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { const timer = window.setTimeout(() => { void load(); }, 0); return () => window.clearTimeout(timer); }, [load]);

  async function createUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setError(""); setMessage("");
    try {
      await apiFetch("/api/v1/auth/users", { method: "POST", body: JSON.stringify({ username, email: email || null, password, role }) });
      setUsername(""); setEmail(""); setPassword(""); setMessage("Account created."); await load();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not create account"); }
  }

  async function setUserActive(userId: string, active: boolean) {
    setError(""); setMessage("");
    try {
      await apiFetch(`/api/v1/auth/users/${encodeURIComponent(userId)}/status`, {
        method: "PATCH", body: JSON.stringify({ active }),
      });
      setMessage(active ? "Analyst account reactivated." : "Analyst account deactivated; existing sessions were revoked.");
      await load();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not update analyst account"); }
  }

  async function createCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setError(""); setMessage(""); setIssuedCredential("");
    try {
      const result = await apiFetch<{ credential: string }>("/api/v1/collector-credentials", {
        method: "POST", body: JSON.stringify({ label: credentialLabel }),
      });
      setCredentialLabel(""); setIssuedCredential(result.credential);
      setMessage("Credential created. Copy it now; it will not be shown again."); await load();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not create credential"); }
  }

  async function revokeCredential(credentialId: string) {
    setError(""); setMessage("");
    try {
      await apiFetch(`/api/v1/collector-credentials/${encodeURIComponent(credentialId)}`, { method: "DELETE" });
      setMessage("Collector credential revoked."); await load();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not revoke credential"); }
  }

  async function rotateCredential(credentialId: string) {
    setError(""); setMessage(""); setIssuedCredential("");
    try {
      const result = await apiFetch<{ credential: string; previous_key_valid_until: string }>(
        `/api/v1/collector-credentials/${encodeURIComponent(credentialId)}/rotate`,
        { method: "POST" },
      );
      setIssuedCredential(result.credential);
      setMessage(`New key issued. Update the collector within one hour; the old key expires ${new Date(result.previous_key_valid_until).toLocaleString()}.`);
      await load();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not rotate credential"); }
  }

  return (
    <div className="space-y-6">
      <header><p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-300/75">Organization administration</p><h1 className="text-2xl font-semibold text-slate-100">Settings</h1><p className="mt-1.5 text-sm text-slate-500">Manage this organization’s analyst accounts and collector access.</p></header>
      {error ? <div role="alert" className="rounded-lg border border-rose-400/20 bg-rose-400/[0.06] p-3 text-xs text-rose-200">{error}</div> : null}{message ? <div role="status" className="rounded-lg border border-emerald-300/15 bg-emerald-300/[0.05] p-3 text-xs text-emerald-100">{message}</div> : null}
      {loading ? <p className="text-xs text-slate-500">Loading settings…</p> : isAdmin ? <>
        <section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-5"><h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-200"><ShieldCheck size={15} className="text-cyan-300" />Create user account</h2><form onSubmit={createUser} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5"><label><span className="mb-1.5 block text-[10px] text-slate-500">Username</span><input required minLength={3} pattern="[A-Za-z0-9_.-]+" value={username} onChange={(event) => setUsername(event.target.value)} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-200" /></label><label><span className="mb-1.5 block text-[10px] text-slate-500">Verified identity email for SSO (optional)</span><input type="email" maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-200" /></label><label><span className="mb-1.5 block text-[10px] text-slate-500">Temporary password (12+ characters)</span><input required minLength={12} type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-200" /></label><label><span className="mb-1.5 block text-[10px] text-slate-500">Role</span><select value={role} onChange={(event) => setRole(event.target.value)} className="h-9 w-full rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-200"><option value="analyst">Analyst</option><option value="readonly">Read-only analyst</option><option value="admin">Admin</option></select></label><div className="flex items-end"><button className="flex h-9 items-center gap-1.5 rounded-lg bg-cyan-300 px-3 text-xs font-semibold text-[#06202a]"><Plus size={13} /> Create account</button></div></form></section>
        <section className="overflow-hidden rounded-xl border border-white/[0.07] bg-[#0c1421]"><div className="border-b border-white/[0.06] px-4 py-4"><h2 className="text-sm font-semibold text-slate-200">User accounts</h2></div>{users.map((item) => <div key={item.id} className="flex items-center justify-between gap-3 border-b border-white/[0.045] px-4 py-3 last:border-0"><div><p className="text-xs text-slate-300">{item.username}</p><p className="mt-1 text-[10px] capitalize text-slate-600">{item.role}{item.email ? ` · ${item.email}` : ""} · {item.active ? "active" : "inactive"}</p></div><div className="flex items-center gap-3"><span className="text-right text-[10px] text-slate-600">Last login<br />{item.last_login ? new Date(item.last_login).toLocaleString() : "Never"}</span>{item.id !== currentUserId ? <button onClick={() => void setUserActive(item.id, !item.active)} className={`h-8 rounded-lg border px-2.5 text-[10px] ${item.active ? "border-rose-300/15 text-rose-200 hover:bg-rose-300/[0.06]" : "border-emerald-300/15 text-emerald-200 hover:bg-emerald-300/[0.06]"}`}>{item.active ? "Deactivate" : "Reactivate"}</button> : <span className="text-[10px] text-slate-600">You</span>}</div></div>)}</section>
        <section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-5"><h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200"><KeyRound size={15} className="text-cyan-300" />Create organization collector key</h2><p className="mb-4 text-[11px] leading-5 text-slate-500">Each key is limited to this organization. Store it in the collector host’s secret environment; BLACKSIGNAL keeps only its hash.</p><form onSubmit={createCredential} className="flex flex-col gap-3 sm:flex-row"><input required minLength={2} maxLength={80} value={credentialLabel} onChange={(event) => setCredentialLabel(event.target.value)} className="h-9 min-w-0 flex-1 rounded-lg border border-white/[0.08] bg-[#080d16] px-3 text-xs text-slate-200" placeholder="Production Windows collector" /><button className="flex h-9 items-center justify-center gap-1.5 rounded-lg bg-cyan-300 px-3 text-xs font-semibold text-[#06202a]"><Plus size={13} /> Create key</button></form>{issuedCredential ? <div className="mt-4 rounded-lg border border-amber-300/20 bg-amber-300/[0.04] p-3"><p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-amber-200">Shown once — copy to your secret store</p><code className="block break-all text-xs text-slate-200">{issuedCredential}</code></div> : null}</section>
        <section className="overflow-hidden rounded-xl border border-white/[0.07] bg-[#0c1421]"><div className="border-b border-white/[0.06] px-4 py-4"><h2 className="text-sm font-semibold text-slate-200">Collector credentials</h2></div>{credentials.length ? credentials.map((item) => <div key={item.credential_id} className="flex flex-col gap-3 border-b border-white/[0.045] px-4 py-3 last:border-0 sm:flex-row sm:items-center"><div className="min-w-0 flex-1"><p className="truncate text-xs text-slate-300">{item.label}</p><p className="mt-1 text-[10px] text-slate-600">{item.active ? "Active" : "Revoked"} · created {new Date(item.created_at).toLocaleString()}{item.last_used_at ? ` · last used ${new Date(item.last_used_at).toLocaleString()}` : ""}{item.active && item.previous_valid_until ? ` · previous key valid until ${new Date(item.previous_valid_until).toLocaleString()}` : ""}</p></div>{item.active ? <div className="flex gap-2"><button onClick={() => void rotateCredential(item.credential_id)} className="flex h-8 items-center gap-1.5 rounded-lg border border-cyan-300/15 px-2.5 text-[10px] text-cyan-200 hover:bg-cyan-300/[0.06]"><RefreshCw size={12} /> Rotate</button><button onClick={() => void revokeCredential(item.credential_id)} className="flex h-8 items-center gap-1.5 rounded-lg border border-rose-300/15 px-2.5 text-[10px] text-rose-200 hover:bg-rose-300/[0.06]"><Trash2 size={12} /> Revoke</button></div> : null}</div>) : <p className="p-4 text-xs text-slate-600">No organization keys have been created.</p>}</section>
      </> : <section className="rounded-xl border border-white/[0.07] bg-[#0c1421] p-5 text-sm text-slate-400">Account management is restricted to administrators.</section>}
    </div>
  );
}
