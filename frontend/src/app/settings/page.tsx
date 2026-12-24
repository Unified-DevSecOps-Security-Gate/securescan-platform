"use client";

import { useState } from "react";
import { apiFetch } from "@/lib/api";

export default function SettingsPage() {
  const [retentionDays, setRetentionDays] = useState(365);
  const [requireMfa, setRequireMfa] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const orgId = localStorage.getItem("ss_org_id");
    if (!orgId) return;
    try {
      await apiFetch(`/orgs/${orgId}/security-settings`, {
        method: "PATCH",
        body: JSON.stringify({ retention_days: retentionDays, require_mfa_for_privileged: requireMfa }),
      });
      setMsg("Security and data retention settings updated.");
    } catch (err: any) {
      setMsg(err.message);
    }
  }

  return (
    <div className="max-w-lg space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Security & Data Retention</h1>
        <p className="text-sm text-slate-400">Enforce MFA for privileged roles and configure retention windows</p>
      </div>
      <form onSubmit={save} className="p-6 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
        <div>
          <label className="block text-xs text-slate-400 mb-1">Data Retention (Days)</label>
          <input
            type="number"
            min={30}
            max={3650}
            value={retentionDays}
            onChange={(e) => setRetentionDays(Number(e.target.value))}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
          />
        </div>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={requireMfa} onChange={(e) => setRequireMfa(e.target.checked)} />
          Require MFA for Owner and Admin roles
        </label>
        <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">
          Save Policy
        </button>
      </form>
      {msg && <div className="p-3 rounded-lg bg-slate-800 text-sm text-emerald-300">{msg}</div>}
    </div>
  );
}
