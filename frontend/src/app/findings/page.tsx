"use client";

import { useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

interface Finding {
  id: string;
  title: string;
  severity: string;
  confidence: string;
  risk_score: number;
  location: string;
  status: string;
  remediation: string;
}

export default function FindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [severity, setSeverity] = useState("");

  async function load() {
    try {
      const qs = severity ? `?severity=${severity}` : "";
      setFindings(await apiFetch<Finding[]>(`/findings${qs}`));
    } catch {
      setFindings([]);
    }
  }

  useEffect(() => {
    load();
  }, [severity]);

  async function requestRetest(id: string) {
    await apiFetch(`/findings/${id}/retest`, { method: "POST" });
    await load();
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Vulnerability Findings</h1>
          <p className="text-sm text-slate-400">Prioritized by risk score (severity, confidence, exposure, criticality)</p>
        </div>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-xl bg-slate-900 border border-slate-800 overflow-hidden">
          <table className="w-full text-sm text-left">
            <thead className="bg-slate-950 text-slate-400 text-xs uppercase">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Title</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {findings.map((f) => (
                <tr key={f.id} onClick={() => setSelected(f)} className="cursor-pointer hover:bg-slate-800/50">
                  <td className="px-4 py-3 uppercase text-xs font-bold text-rose-400">{f.severity}</td>
                  <td className="px-4 py-3 text-white">{f.title}</td>
                  <td className="px-4 py-3 font-mono text-xs">{f.risk_score}</td>
                  <td className="px-4 py-3 text-xs text-slate-300">{f.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
          {selected ? (
            <>
              <div className="text-lg font-semibold text-white">{selected.title}</div>
              <div className="text-xs font-mono text-sky-400 break-all">{selected.location}</div>
              <div className="text-xs text-slate-400">Confidence: {selected.confidence} | Risk: {selected.risk_score}</div>
              <div>
                <div className="text-xs font-semibold uppercase text-slate-400 mb-1">Remediation Guidance</div>
                <p className="text-sm text-slate-300">{selected.remediation}</p>
              </div>
              <button
                onClick={() => requestRetest(selected.id)}
                className="w-full py-2 rounded-lg bg-sky-700 hover:bg-sky-600 text-white text-sm font-medium"
              >
                Request Retest
              </button>
            </>
          ) : (
            <div className="text-sm text-slate-400">Select a finding to view remediation guidance and triage actions.</div>
          )}
        </div>
      </div>
    </div>
  );
}
