"use client";

import { useState } from "react";
import { apiFetch } from "@/lib/api";

export default function AuthPage() {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [mfaSecret, setMfaSecret] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setStatus(null);
    try {
      const endpoint = mode === "login" ? "/auth/login" : "/auth/register";
      const payload =
        mode === "login"
          ? { email, password, ...(mfaCode ? { mfa_code: mfaCode } : {}) }
          : { email, password, full_name: fullName, organization_name: orgName };
      const res = await apiFetch<{ access_token: string; org_id: string; role: string }>(endpoint, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      localStorage.setItem("ss_token", res.access_token);
      if (res.org_id) localStorage.setItem("ss_org_id", res.org_id);
      setStatus(`Authenticated as ${res.role} in org ${res.org_id}`);
    } catch (err: any) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function setupMfa() {
    try {
      const res = await apiFetch<{ secret: string }>("/auth/mfa/setup", { method: "POST" });
      setMfaSecret(res.secret);
    } catch (err: any) {
      setStatus(`MFA setup error: ${err.message}`);
    }
  }

  return (
    <div className="max-w-lg space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Authentication & MFA</h1>
        <p className="text-sm text-slate-400">OIDC / Argon2id authentication with TOTP multi-factor security</p>
      </div>

      <div className="flex gap-2">
        <button
          onClick={() => setMode("login")}
          className={`px-4 py-2 rounded-lg text-sm font-medium ${mode === "login" ? "bg-emerald-600 text-white" : "bg-slate-800 text-slate-300"}`}
        >
          Sign In
        </button>
        <button
          onClick={() => setMode("register")}
          className={`px-4 py-2 rounded-lg text-sm font-medium ${mode === "register" ? "bg-emerald-600 text-white" : "bg-slate-800 text-slate-300"}`}
        >
          Create Organization
        </button>
      </div>

      <form onSubmit={handleSubmit} className="p-6 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
        {mode === "register" && (
          <>
            <input
              type="text"
              placeholder="Full Name"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
            />
            <input
              type="text"
              placeholder="Organization Name"
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
            />
          </>
        )}
        <input
          type="email"
          placeholder="Work Email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
          className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
        />
        <input
          type="password"
          placeholder="Password (min 12 chars)"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
        />
        {mode === "login" && (
          <input
            type="text"
            placeholder="6-digit TOTP Code (only if MFA is enabled)"
            value={mfaCode}
            onChange={(e) => setMfaCode(e.target.value)}
            maxLength={8}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
          />
        )}
        <button type="submit" className="w-full py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-sm">
          {mode === "login" ? "Sign In" : "Register & Create Org"}
        </button>
      </form>

      <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
        <div className="text-sm font-semibold text-white">Enroll TOTP MFA</div>
        <button onClick={setupMfa} className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm">
          Generate MFA Secret
        </button>
        {mfaSecret && <div className="text-xs font-mono text-emerald-400">Secret: {mfaSecret}</div>}
      </div>

      {status && <div className="p-3 rounded-lg bg-slate-800 text-sm text-slate-200">{status}</div>}
    </div>
  );
}
