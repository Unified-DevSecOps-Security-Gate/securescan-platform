"use client";

import { useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

export default function IntegrationsPage() {
  const [items, setItems] = useState<any[]>([]);
  const [name, setName] = useState("");
  const [type, setType] = useState("slack");

  async function load() {
    try {
      setItems(await apiFetch<any[]>("/integrations"));
    } catch {
      setItems([]);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    await apiFetch("/integrations", {
      method: "POST",
      body: JSON.stringify({ name, integration_type: type, config: {} }),
    });
    setName("");
    await load();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Integrations & CI/CD Gates</h1>
        <p className="text-sm text-slate-400">Connect GitHub, GitLab, Jira, Linear, Slack, Teams, Email, and Webhooks</p>
      </div>

      <form onSubmit={create} className="p-5 rounded-xl bg-slate-900 border border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-3">
        <input placeholder="Integration Name" value={name} onChange={(e) => setName(e.target.value)} required className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm" />
        <select value={type} onChange={(e) => setType(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm">
          <option value="slack">Slack</option>
          <option value="jira">Jira</option>
          <option value="linear">Linear</option>
          <option value="github">GitHub</option>
          <option value="gitlab">GitLab</option>
          <option value="webhook">Webhook</option>
        </select>
        <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">Add Integration</button>
      </form>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {items.map((i) => (
          <div key={i.id} className="p-4 rounded-xl bg-slate-900 border border-slate-800">
            <div className="text-xs uppercase text-emerald-400">{i.type}</div>
            <div className="text-white font-semibold mt-1">{i.name}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
