const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";

export async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = typeof window !== "undefined" ? localStorage.getItem("ss_token") : null;
  const orgId = typeof window !== "undefined" ? localStorage.getItem("ss_org_id") : null;

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> || {}),
  };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (orgId) headers["X-Organization-ID"] = orgId;

  const res = await fetch(`${API_URL}${path}`, { ...options, headers });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ detail: res.statusText }));
    let message = res.statusText || "API request failed";
    if (typeof body?.detail === "string") {
      message = body.detail;
    } else if (Array.isArray(body?.detail)) {
      message = body.detail
        .map((e: any) => {
          const field = Array.isArray(e?.loc) ? e.loc[e.loc.length - 1] : "";
          return field ? `${field}: ${e.msg}` : e?.msg || JSON.stringify(e);
        })
        .join("; ");
    } else if (body?.detail) {
      message = JSON.stringify(body.detail);
    }
    throw new Error(message);
  }
  if (res.status === 204) return {} as T;
  return res.json();
}
