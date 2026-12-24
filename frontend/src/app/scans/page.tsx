"use client";

import { useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

interface ScanJob {
  id: string;
  asset_id: string;
  profile: string;
  status: string;
  stats: Record<string, number>;
  created_at: string;
}

export default function ScansPage() {
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [assetId, setAssetId] = useState("");
  const [profile, setProfile] = useState("standard");
  const [confirmAuth, setConfirmAuth] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  async function load() {
    try {
      setScans(await apiFetch<ScanJob[]>("/scans"));
    } catch (e: any) {
      setMsg(e.message);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function launch(e: React.FormEvent) {
    e.preventDefault();
    setMsg(null);
    try {
      await apiFetch("/scans", {
        method: "POST",
        body: JSON.stringify({ asset_id: assetId, profile, confirm_authorization: confirmAuth }),
      });
      setMsg("Scan job queued successfully.");
      await load();
    } catch (err: any) {
      setMsg(`Blocked: ${err.message}`);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Scans & History</h1>
        <p className="text-sm text-slate-400">Launch scope-enforced scans and monitor live worker execution</p>
      </div>

      <form onSubmit={launch} className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            placeholder="Verified Asset ID (UUID)"
            value={assetId}
            onChange={(e) => setAssetId(e.target.value)}
            required
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
          />
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value)}
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
          >
            <option value="passive">Passive (Read-only)</option>
            <option value="standard">Standard (Safe Active)</option>
            <option value="authenticated">Authenticated</option>
            <option value="api">API</option>
            <option value="mobile_static">Mobile Static (Phase 2)</option>
          </select>
          <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">
            Launch Scan
          </button>
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={confirmAuth} onChange={(e) => setConfirmAuth(e.target.checked)} />
          I confirm this organization owns or has explicit written authorization to scan this asset within configured scope limits.
        </label>
      </form>

      {msg && <div className="p-3 rounded-lg bg-slate-800 text-sm text-slate-200">{msg}</div>}

      <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-950 text-slate-400 text-xs uppercase">
            <tr>
              <th className="px-4 py-3">Scan ID</th>
              <th className="px-4 py-3">Profile</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Findings Stats</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {scans.map((s) => (
              <tr key={s.id}>
                <td className="px-4 py-3 font-mono text-xs">{s.id}</td>
                <td className="px-4 py-3 uppercase text-xs">{s.profile}</td>
                <td className="px-4 py-3 text-xs">{s.status}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-400">{JSON.stringify(s.stats)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
