"use client";

import { useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

interface Member {
  user_id: string;
  email: string;
  full_name: string;
  role: string;
  mfa_enabled: boolean;
}

export default function TeamPage() {
  const [members, setMembers] = useState<Member[]>([]);
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [role, setRole] = useState("security_analyst");

  async function load() {
    const orgId = localStorage.getItem("ss_org_id");
    if (!orgId) return;
    try {
      setMembers(await apiFetch<Member[]>(`/orgs/${orgId}/members`));
    } catch {
      setMembers([]);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function invite(e: React.FormEvent) {
    e.preventDefault();
    const orgId = localStorage.getItem("ss_org_id");
    if (!orgId) return;
    await apiFetch(`/orgs/${orgId}/members/invite`, {
      method: "POST",
      body: JSON.stringify({ email, full_name: fullName, role }),
    });
    setEmail("");
    setFullName("");
    await load();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Team & Role Management</h1>
        <p className="text-sm text-slate-400">Owner, Admin, Security Analyst, Developer, Viewer, and Service Accounts</p>
      </div>

      <form onSubmit={invite} className="p-5 rounded-xl bg-slate-900 border border-slate-800 grid grid-cols-1 md:grid-cols-4 gap-3">
        <input placeholder="Name" value={fullName} onChange={(e) => setFullName(e.target.value)} required className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm" />
        <input placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} required className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm" />
        <select value={role} onChange={(e) => setRole(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm">
          <option value="admin">Admin</option>
          <option value="security_analyst">Security Analyst</option>
          <option value="developer">Developer</option>
          <option value="viewer">Viewer</option>
        </select>
        <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">Invite Member</button>
      </form>

      <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-950 text-slate-400 text-xs uppercase">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">MFA</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {members.map((m) => (
              <tr key={m.user_id}>
                <td className="px-4 py-3 text-white">{m.full_name}</td>
                <td className="px-4 py-3 text-slate-300">{m.email}</td>
                <td className="px-4 py-3 uppercase text-xs text-sky-400">{m.role}</td>
                <td className="px-4 py-3 text-xs">{m.mfa_enabled ? "Enabled" : "Off"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
