import { Link, NavLink, Outlet } from "react-router-dom";
import logo from "../assets/logo.png";

const NAV = [
  { to: "/", label: "Dashboard", icon: "▦", end: true },
  { to: "/investigate", label: "New investigation", icon: "🔎", end: false },
  { to: "/investigations", label: "Investigations", icon: "🗂️", end: false },
  { to: "/ruleset", label: "Risk ruleset", icon: "⚖️", end: false },
];

// Officer identity is display-only, read from a meta tag the gateway injects
// (falls back gracefully). It is never an auth signal — the session cookie is.
function officerEmail(): string {
  return document.querySelector<HTMLMetaElement>('meta[name="officer-email"]')?.content || "officer";
}

export function Layout() {
  const email = officerEmail();
  const initials = email.slice(0, 2).toUpperCase();
  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 flex h-screen w-[244px] flex-none flex-col bg-brand-purple px-4 py-5 text-white">
        {/* Real brand: the Zamupay logo (white/gold, made for a dark ground) with
            the tool name beneath it. "Web Crawler" is the project's own name for
            this tool (the portal button) — a placeholder the team may finalize. */}
        <Link to="/" className="flex flex-col gap-1.5 px-2 pb-5">
          <img src={logo} alt="Zamupay" className="w-40 max-w-full" />
        </Link>
        <nav className="flex flex-col gap-0.5">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-[10px] px-3 py-2.5 text-sm font-medium transition ${
                  isActive ? "bg-white/15 text-white" : "text-white/80 hover:bg-white/10 hover:text-white"}`}>
              <span className="w-[18px] text-center">{n.icon}</span> {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="flex-1" />
        <a href="/handoff-required"
          className="flex items-center gap-3 rounded-[10px] px-3 py-2.5 text-sm font-medium text-white/80 hover:bg-white/10">
          <span className="w-[18px] text-center">↩︎</span> Return to portal
        </a>
      </aside>

      <main className="min-w-0 flex-1">
        <div className="flex justify-end px-8 py-4">
          <div className="flex items-center gap-2.5 text-ink">
            <div className="grid h-9 w-9 place-items-center rounded-full bg-brand-purple text-xs font-bold text-white shadow-[0_0_0_2px_#fff,0_0_0_3px_var(--color-line)]">{initials}</div>
            <span className="text-[13px] text-muted">{email}</span>
          </div>
        </div>
        <div className="mx-auto max-w-[1080px] px-8 pb-12">
          <Outlet />
        </div>
      </main>
    </div>
  );
}

export function PageHeader({ title, subtitle }: { title: string; subtitle?: string }) {
  return (
    <header className="mb-5">
      <h1 className="text-[26px] font-bold text-ink" style={{ textWrap: "balance" }}>{title}</h1>
      {subtitle && <p className="mt-1 text-muted">{subtitle}</p>}
    </header>
  );
}

// Breadcrumb trail so it's always obvious where you are and how to get back.
// Items with `to` are clickable (router links — no full-page reload); the last
// item is the current location (plain text).
export type Crumb = { label: string; to?: string };

export function Breadcrumbs({ items }: { items: Crumb[] }) {
  return (
    <nav aria-label="Breadcrumb" className="mb-3 flex flex-wrap items-center gap-1.5 text-[13px] text-muted">
      {items.map((c, i) => {
        const last = i === items.length - 1;
        return (
          <span key={i} className="flex items-center gap-1.5">
            {c.to && !last
              ? <Link to={c.to} className="font-medium text-brand-purple hover:underline">{c.label}</Link>
              : <span className={last ? "font-medium text-ink" : ""}>{c.label}</span>}
            {!last && <span className="text-muted/60">›</span>}
          </span>
        );
      })}
    </nav>
  );
}
