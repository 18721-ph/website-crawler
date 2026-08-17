import type { Investigation } from "../../api/types";
import { Card, Empty } from "../ui/Card";
import { ModuleStatusBadge } from "../ui/StatusBadge";

// Technology is EVIDENCE, not a risk signal — deliberately NOT color-coded
// good/bad. Just neutral chips with the detected confidence.
export function TechnologyList({ inv }: { inv: Investigation }) {
  const tech = inv.tech_stack;
  if (!tech) return <Card title="Technology"><Empty>No technology data.</Empty></Card>;
  const techs = tech.technologies ?? [];
  return (
    <Card title="Technology stack" sub="Detected platform/stack — evidence, not a risk signal">
      <div className="mb-3"><ModuleStatusBadge status={tech.status} /></div>
      {techs.length === 0 ? <Empty>No technologies identified.</Empty> : (
        <div className="flex flex-wrap gap-2">
          {techs.map((t) => (
            <span key={t.name}
              className="inline-flex items-center gap-1.5 rounded-full border border-line bg-page px-3 py-1 text-sm text-ink">
              <span className="font-medium">{t.name}</span>
              <span className="text-xs text-muted">· {t.category}</span>
              <span className="text-xs text-muted">· {t.confidence}</span>
            </span>
          ))}
        </div>
      )}
    </Card>
  );
}
