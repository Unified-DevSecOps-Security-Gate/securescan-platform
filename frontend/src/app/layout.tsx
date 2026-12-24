import type { Metadata } from "next";
import Link from "next/link";
import {
  ShieldCheck,
  LayoutDashboard,
  Globe,
  Radar,
  Bug,
  FileText,
  Users,
  Plug,
  ScrollText,
  Settings,
  Lock,
} from "lucide-react";
import "./globals.css";

export const metadata: Metadata = {
  title: "SecureScan — Defensive Vulnerability Management",
  description: "Multi-tenant authorized vulnerability discovery, triage, and DevSecOps governance.",
};

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/assets", label: "Assets & Verify", icon: Globe },
  { href: "/scans", label: "Scans & History", icon: Radar },
  { href: "/findings", label: "Findings", icon: Bug },
  { href: "/reports", label: "Reports & Exports", icon: FileText },
  { href: "/team", label: "Team & RBAC", icon: Users },
  { href: "/integrations", label: "Integrations & CI", icon: Plug },
  { href: "/audit-logs", label: "Audit Log", icon: ScrollText },
  { href: "/settings", label: "Security Settings", icon: Settings },
  { href: "/auth", label: "Sign In / MFA", icon: Lock },
];

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen flex bg-slate-950 text-slate-100">
        <aside className="w-64 shrink-0 border-r border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2.5 px-2 py-3 mb-6 border-b border-slate-800">
              <ShieldCheck className="w-7 h-7 text-emerald-400" />
              <div>
                <div className="font-bold text-lg tracking-tight text-white">SecureScan</div>
                <div className="text-[11px] text-emerald-400 uppercase tracking-wider">Defensive SaaS</div>
              </div>
            </div>
            <nav className="space-y-1">
              {NAV_ITEMS.map(({ href, label, icon: Icon }) => (
                <Link
                  key={href}
                  href={href}
                  className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800 hover:text-white transition"
                >
                  <Icon className="w-4 h-4 text-slate-400" />
                  <span>{label}</span>
                </Link>
              ))}
            </nav>
          </div>
          <div className="p-3 rounded-lg bg-slate-800/60 border border-slate-700/60 text-xs text-slate-400">
            <div className="font-medium text-slate-200 mb-1">Authorized Scope Only</div>
            All active scans require verified asset ownership and explicit authorization.
          </div>
        </aside>
        <main className="flex-1 p-8 overflow-y-auto">{children}</main>
      </body>
    </html>
  );
}
