"use client";

import { useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

interface Asset {
  id: string;
  name: string;
  asset_type: string;
  target_uri: string;
  criticality: string;
  verification_status: string;
  authorization_confirmed_at: string | null;
}

export default function AssetsPage() {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [name, setName] = useState("");
  const [assetType, setAssetType] = useState("website");
  const [targetUri, setTargetUri] = useState("");
  const [message, setMessage] = useState<string | null>(null);

  async function load() {
    try {
      setAssets(await apiFetch<Asset[]>("/assets"));
    } catch (e: any) {
      setMessage(e.message);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function addAsset(e: React.FormEvent) {
    e.preventDefault();
    setMessage(null);
    try {
      await apiFetch("/assets", {
        method: "POST",
        body: JSON.stringify({ name, asset_type: assetType, target_uri: targetUri }),
      });
      setName("");
      setTargetUri("");
      await load();
    } catch (err: any) {
      setMessage(err.message);
    }
  }

  async function requestChallenge(id: string) {
    try {
      const res = await apiFetch<{ instructions: string }>(`/assets/${id}/verify/challenge`, {
        method: "POST",
        body: JSON.stringify({ method: "dns_txt" }),
      });
      setMessage(res.instructions);
    } catch (err: any) {
      setMessage(err.message);
    }
  }

  async function verifyAsset(id: string) {
    try {
      const res = await apiFetch<{ verification_status: string }>(`/assets/${id}/verify/check`, { method: "POST" });
      setMessage(`Verification result: ${res.verification_status}`);
      await load();
    } catch (err: any) {
      setMessage(err.message);
    }
  }

  async function uploadArtifact(id: string, file: File) {
    const apiBase = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";
    const token = localStorage.getItem("ss_token") || "";
    const orgId = localStorage.getItem("ss_org_id") || "";
    const formData = new FormData();
    formData.append("file", file);
    const res = await fetch(`${apiBase}/assets/${id}/artifacts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "X-Organization-ID": orgId },
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) {
      setMessage(`Upload error: ${data.detail || res.statusText}`);
      return;
    }
    setMessage(`Artifact '${data.filename}' uploaded (SHA-256: ${data.sha256.slice(0, 12)}...). Scan job ${data.scan_job_id} queued.`);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Asset Inventory & Verification</h1>
        <p className="text-sm text-slate-400">Register authorized domains, APIs, and apps. Ownership proof is mandatory before active scanning.</p>
      </div>

      <form onSubmit={addAsset} className="p-5 rounded-xl bg-slate-900 border border-slate-800 grid grid-cols-1 md:grid-cols-4 gap-3">
        <input
          placeholder="Asset Name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          required
          className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
        />
        <select
          value={assetType}
          onChange={(e) => setAssetType(e.target.value)}
          className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
        >
          <option value="website">Website (HTTPS)</option>
          <option value="api">API (OpenAPI/REST)</option>
          <option value="mobile">Mobile (APK/AAB)</option>
          <option value="desktop">Desktop Binary</option>
        </select>
        <input
          placeholder="https://app.example.com"
          value={targetUri}
          onChange={(e) => setTargetUri(e.target.value)}
          required
          className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm"
        />
        <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">
          Register Asset
        </button>
      </form>

      <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 text-xs text-slate-300">
        <span className="font-semibold text-emerald-400">Uploading APK / Desktop Binaries:</span> Select{" "}
        <span className="font-mono text-white">Mobile (APK/AAB)</span> or{" "}
        <span className="font-mono text-white">Desktop Binary</span> above, enter an app identifier (e.g.{" "}
        <span className="font-mono text-sky-400">com.example.app</span>), click <span className="font-semibold text-white">Register Asset</span>,
        and then click <span className="font-semibold text-emerald-400">Upload Artifact</span> in the table below.
      </div>

      {message && <div className="p-3 rounded-lg bg-slate-800 text-sm text-emerald-300">{message}</div>}

      <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-950 text-slate-400 text-xs uppercase">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Verification</th>
              <th className="px-4 py-3">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {assets.map((a) => (
              <tr key={a.id}>
                <td className="px-4 py-3 font-medium text-white">{a.name}</td>
                <td className="px-4 py-3 uppercase text-xs text-slate-400">{a.asset_type}</td>
                <td className="px-4 py-3 font-mono text-xs text-sky-400">{a.target_uri}</td>
                <td className="px-4 py-3">
                  <span className={`px-2 py-0.5 rounded text-xs ${a.verification_status === "verified" ? "bg-emerald-950 text-emerald-300" : "bg-amber-950 text-amber-300"}`}>
                    {a.verification_status}
                  </span>
                </td>
                <td className="px-4 py-3 space-x-2">
                  {(a.asset_type === "website" || a.asset_type === "api") ? (
                    <>
                      <button onClick={() => requestChallenge(a.id)} className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs">
                        Get DNS Challenge
                      </button>
                      <button onClick={() => verifyAsset(a.id)} className="px-2.5 py-1 rounded bg-sky-700 hover:bg-sky-600 text-xs text-white">
                        Verify Now
                      </button>
                    </>
                  ) : (
                    <label className="px-2.5 py-1 rounded bg-emerald-700 hover:bg-emerald-600 text-xs text-white cursor-pointer">
                      Upload Artifact
                      <input
                        type="file"
                        className="hidden"
                        onChange={(e) => {
                          const f = e.target.files?.[0];
                          if (f) uploadArtifact(a.id, f);
                        }}
                      />
                    </label>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
