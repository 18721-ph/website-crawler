import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { Breadcrumbs, PageHeader } from "../components/Layout";
import { Card } from "../components/ui/Card";

// merchant_url prefill comes from a meta tag the gateway injects from the JWT.
function prefill(): string {
  return document.querySelector<HTMLMetaElement>('meta[name="merchant-url"]')?.content || "";
}

export function NewInvestigation() {
  const nav = useNavigate();
  const [url, setUrl] = useState(prefill());
  const [force, setForce] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function start() {
    setErr(null);
    if (!url.trim()) { setErr("Enter a URL."); return; }
    setBusy(true);
    const res = await api.startInvestigation(url.trim(), { force });
    setBusy(false);
    if (res.ok && res.data.investigation_id) {
      nav(`/investigations/${res.data.investigation_id}`);
    } else {
      setErr((res.data as { error?: { message: string } })?.error?.message || "Could not start.");
    }
  }

  return (
    <div>
      <Breadcrumbs items={[
        { label: "Dashboard", to: "/" },
        { label: "New investigation" },
      ]} />
      <PageHeader title="New investigation"
        subtitle="Enter a merchant's website to run the full set of registration, security, content and risk checks." />
      <Card title="Start an investigation"
        sub="The address is checked for safety before we contact the site.">
        <label className="mb-1.5 block text-[13px] font-semibold text-ink">Merchant website address</label>
        <input value={url} onChange={(e) => setUrl(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && start()} placeholder="example.com"
          className="w-full rounded-lg border border-line p-3 text-ink outline-none focus:border-brand-purple focus:ring-2 focus:ring-brand-purple-soft" />
        {err && <div className="mt-3 rounded-lg bg-sev-high-soft px-3 py-2 text-sm text-sev-high">{err}</div>}
        <div className="mt-4 flex flex-wrap items-center gap-4">
          <button onClick={start} disabled={busy}
            className="inline-flex items-center gap-2 rounded-full bg-brand-purple px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-purple-hover disabled:opacity-50">
            ▶ {busy ? "Starting…" : "Start investigation"}
          </button>
          <button type="button" onClick={() => nav(-1)}
            className="rounded-full border border-line px-5 py-2.5 text-sm font-semibold text-brand-purple hover:bg-brand-purple-soft">
            Cancel
          </button>
          <label className="flex items-center gap-2 text-sm text-muted"
            title="Ignore a result from the last 24 hours and check the site again now.">
            <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
            Re-check now (ignore recent result)
          </label>
        </div>
      </Card>
    </div>
  );
}
