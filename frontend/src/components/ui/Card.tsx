export function Card({ title, sub, children, className = "" }: {
  title?: string; sub?: string; children: React.ReactNode; className?: string;
}) {
  return (
    <div className={`rounded-[14px] border border-line bg-white p-6 shadow-[0_1px_3px_rgba(28,20,51,.06),0_8px_24px_rgba(28,20,51,.05)] ${className}`}>
      {title && <h2 className="mb-1 text-base font-bold text-ink">{title}</h2>}
      {sub && <p className="mb-4 text-[13px] text-muted">{sub}</p>}
      {children}
    </div>
  );
}

export function KV({ rows }: { rows: Array<[React.ReactNode, React.ReactNode]> }) {
  return (
    <dl className="grid grid-cols-[150px_1fr] gap-x-4 gap-y-2 text-sm">
      {rows.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="break-words text-ink">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <p className="text-sm text-muted">{children}</p>;
}
