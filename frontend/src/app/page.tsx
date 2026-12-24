"use client";

import { useEffect, useState } from "react";
import { ShieldAlert, CheckCircle2, Globe, Activity } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface Metrics {
  total_assets: number;
  assets_awaiting_verification: number;
  open_findings_by_severity: Record<string, number>;
  new_findings_7d: number;
  new_findings_30d: number;
  total_scans: number;
  scan_success_rate: number;
}

export default function OverviewPage() {
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<Metrics>("/dashboard/metrics")
      .then(setMetrics)
      .catch((err) => setError(err.message));
  }, []);

  const sev = metrics?.open_findings_by_severity || { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };

  return (
    <div className="space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Overview</h1>
          <p className="text-sm text-slate-400">Multi-tenant posture, verified assets, and remediation SLA metrics</p>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-amber-950/50 border border-amber-700/60 text-amber-200 text-sm">
          Sign in on the <a href="/auth" className="underline font-semibold">Sign In / MFA</a> page to load live organization metrics ({error}).
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="flex items-center justify-between text-slate-400 text-sm mb-2">
            <span>Total Assets</span>
            <Globe className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-3xl font-bold text-white">{metrics?.total_assets ?? 0}</div>
          <div className="text-xs text-slate-400 mt-1">{metrics?.assets_awaiting_verification ?? 0} awaiting verification</div>
        </div>

        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="flex items-center justify-between text-slate-400 text-sm mb-2">
            <span>Critical / High Open</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-3xl font-bold text-rose-400">{(sev.critical || 0) + (sev.high || 0)}</div>
          <div className="text-xs text-slate-400 mt-1">{sev.critical || 0} Critical, {sev.high || 0} High</div>
        </div>

        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="flex items-center justify-between text-slate-400 text-sm mb-2">
            <span>New Findings (7d / 30d)</span>
            <Activity className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-3xl font-bold text-white">
            {metrics?.new_findings_7d ?? 0} <span className="text-base font-normal text-slate-400">/ {metrics?.new_findings_30d ?? 0}</span>
          </div>
          <div className="text-xs text-slate-400 mt-1">Deduplicated across scans</div>
        </div>

        <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
          <div className="flex items-center justify-between text-slate-400 text-sm mb-2">
            <span>Scan Success Rate</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-3xl font-bold text-emerald-400">{metrics?.scan_success_rate ?? 100}%</div>
          <div className="text-xs text-slate-400 mt-1">{metrics?.total_scans ?? 0} total scan jobs</div>
        </div>
      </div>

      <div className="p-6 rounded-xl bg-slate-900 border border-slate-800">
        <h2 className="text-lg font-semibold text-white mb-4">Open Findings by Severity</h2>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          {Object.entries(sev).map(([level, count]) => (
            <div key={level} className="p-4 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-xs uppercase tracking-wider text-slate-400">{level}</div>
              <div className="text-2xl font-bold text-white mt-1">{count}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
