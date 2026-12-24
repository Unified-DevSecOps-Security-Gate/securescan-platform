"use client";

export default function ReportsPage() {
  const apiBase = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";

  async function download(fmt: string) {
    const token = localStorage.getItem("ss_token") || "";
    const orgId = localStorage.getItem("ss_org_id") || "";
    const res = await fetch(`${apiBase}/reports/export?fmt=${fmt}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "X-Organization-ID": orgId },
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `securescan-report.${fmt === "sarif" ? "sarif.json" : fmt}`;
    a.click();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Reports & Exports</h1>
        <p className="text-sm text-slate-400">Export audited vulnerability reports in PDF, SARIF v2.1.0, JSON, or CSV</p>
      </div>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {["pdf", "sarif", "json", "csv"].map((fmt) => (
          <button
            key={fmt}
            onClick={() => download(fmt)}
            className="p-6 rounded-xl bg-slate-900 border border-slate-800 hover:border-emerald-500 text-left transition"
          >
            <div className="text-lg font-bold uppercase text-white">{fmt}</div>
            <div className="text-xs text-slate-400 mt-1">Export findings as {fmt.toUpperCase()}</div>
          </button>
        ))}
      </div>
    </div>
  );
}
