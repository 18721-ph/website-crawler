import type { Investigation, InvestigationSummary } from "./types";

// Base is configurable (VITE_API_BASE_URL); empty = same origin as the SPA,
// which is the deployed setup (Django serves both, so the session cookie flows).
const BASE = import.meta.env.VITE_API_BASE_URL ?? "";

export interface Result<T> { ok: boolean; status: number; data: T; }

async function req<T>(method: string, path: string, body?: unknown): Promise<Result<T>> {
  const init: RequestInit = {
    method,
    credentials: "include", // send the handoff session cookie
    headers: { Accept: "application/json" },
  };
  if (body !== undefined) {
    (init.headers as Record<string, string>)["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${BASE}/api/v1${path}`, init);
  let data: unknown = null;
  try { data = await res.json(); } catch { /* empty body */ }
  return { ok: res.ok, status: res.status, data: data as T };
}

export const api = {
  startInvestigation: (url: string, opts?: { merchant_id?: string; force?: boolean }) =>
    req<{ investigation_id: string; status: string; cache_hit: boolean }>(
      "POST", "/investigate/", { url, ...opts }),

  getInvestigation: (id: string) =>
    req<Investigation>("GET", `/investigate/${id}/`),

  listInvestigations: (params: { merchant_id?: string; domain?: string;
    limit?: number; offset?: number } = {}) => {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => v != null && q.set(k, String(v)));
    return req<{ count: number; limit: number; offset: number; results: InvestigationSummary[] }>(
      "GET", `/investigations/?${q.toString()}`);
  },

  recordDecision: (id: string, decision: string, note: string | null) =>
    req<Investigation>("POST", `/investigate/${id}/decision/`, { decision, note }),

  getRuleset: () => req<{ version: number; bands: unknown; recommendations: unknown;
    rules: Array<Record<string, unknown>>; notes: string }>("GET", "/ruleset/"),
};
