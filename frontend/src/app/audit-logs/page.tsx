"use client";

import { useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

export default function AuditLogsPage() {
  const [logs, setLogs] = useState<any[]>([]);
  const [integrity, setIntegrity] = useState<{ chain_valid: boolean; entries_checked: number } | null>(null);

  useEffect(() => {
    apiFetch<any[]>("/audit-logs").then(setLogs).catch(() => setLogs([]));
  }, []);

  async function verifyChain() {
    const res = await apiFetch<{ chain_valid: boolean; entries_checked: number }>("/audit-logs/verify-integrity");
    setIntegrity(res);
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Tamper-Evident Audit Log</h1>
          <p className="text-sm text-slate-400">Append-only SHA-256 hash-chained security event trail</p>
        </div>
        <button onClick={verifyChain} className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">
          Verify Hash Chain
        </button>
      </div>

      {integrity && (
        <div className={`p-3 rounded-lg text-sm ${integrity.chain_valid ? "bg-emerald-950 text-emerald-300" : "bg-rose-950 text-rose-300"}`}>
          Chain Valid: {String(integrity.chain_valid)} ({integrity.entries_checked} entries verified)
        </div>
      )}

      <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-950 text-slate-400 text-xs uppercase">
            <tr>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Resource</th>
              <th className="px-4 py-3">Record Hash</th>
              <th className="px-4 py-3">Timestamp</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {logs.map((l) => (
              <tr key={l.id}>
                <td className="px-4 py-3 font-mono text-xs text-sky-400">{l.action}</td>
                <td className="px-4 py-3 text-xs">{l.resource_type}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-400">{l.record_hash?.slice(0, 16)}...</td>
                <td className="px-4 py-3 text-xs text-slate-400">{l.created_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
