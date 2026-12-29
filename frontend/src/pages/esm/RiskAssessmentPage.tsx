import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Gauge, Info, ShieldCheck } from "lucide-react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { esmApi } from "../../services/esmApi";
import { EndpointStatusBadge, EsmModeBar, RiskScoreBadge, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge } from "../../components/ui/Badge";
import { ProgressBar } from "../../components/ui/Feedback";

export function RiskAssessmentPage() {
  const { mode } = useEsm();
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ["esm-risk", mode],
    queryFn: () => esmApi.risk(mode),
  });

  const assessments = query.data?.assessments ?? [];
  const active = assessments.find((a) => a.endpoint.device_id === selectedId) ?? assessments[0];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management"
        title="AI-Based Endpoint Risk Assessment"
        subtitle="Transparent, documented 0–100 scoring model evaluating 7 security signal categories with explicit unavailable-evidence tracking."
      />

      <EsmModeBar />

      {/* Scoring Model Weights */}
      <SectionCard title="Documented Scoring Methodology" subtitle="Deterministic weights totaling 100 points — no arbitrary scores" icon={<Info className="h-4 w-4" />}>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="flex flex-wrap gap-2">
            {(query.data?.scoring_model.tiers ?? []).map((t) => (
              <Badge key={t.label} tone={t.label === "Critical" || t.label === "High" ? "crit" : t.label === "Moderate" ? "warn" : "ok"}>
                {t.label}: {t.range}
              </Badge>
            ))}
          </div>
          <div className="flex flex-wrap gap-2 text-[11px] text-muted">
            {(query.data?.scoring_model.weights ?? []).map((w) => (
              <span key={w.factor} className="rounded border border-line bg-canvas px-2 py-0.5">
                {w.factor}: <strong className="tnum text-cyan">{w.max_points}</strong>
              </span>
            ))}
          </div>
        </div>
      </SectionCard>

      {assessments.length === 0 ? (
        <div className="rounded-xl border border-line bg-panel p-10 text-center text-xs text-muted">
          No endpoints registered in {mode} mode to evaluate.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <SectionCard title="Fleet Risk Ranking" icon={<Gauge className="h-4 w-4" />} bodyClassName="p-2">
            <div className="space-y-1.5">
              {assessments.map(({ endpoint, assessment }) => (
                <button
                  key={endpoint.device_id}
                  type="button"
                  onClick={() => setSelectedId(endpoint.device_id)}
                  className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg border p-3 text-left text-xs transition ${
                    active?.endpoint.device_id === endpoint.device_id
                      ? "border-cyan/50 bg-brand/10"
                      : "border-line/70 bg-canvas/40 hover:border-line-strong"
                  }`}
                >
                  <div className="min-w-0">
                    <p className="truncate font-semibold text-ink">{endpoint.device_name}</p>
                    <p className="font-mono text-[10px] text-faint">{endpoint.device_id} · {endpoint.os}</p>
                  </div>
                  <RiskScoreBadge score={assessment.score} category={assessment.category} />
                </button>
              ))}
            </div>
          </SectionCard>

          {active && (
            <div className="space-y-4 lg:col-span-2">
              <SectionCard
                title={`${active.endpoint.device_name} — Risk Breakdown`}
                subtitle={`Owner: ${active.endpoint.owner} · Assessed ${new Date(active.assessment.assessed_at).toLocaleString()}`}
                action={
                  <div className="flex items-center gap-2">
                    <EndpointStatusBadge status={active.endpoint.status} />
                    <RiskScoreBadge score={active.assessment.score} category={active.assessment.category} />
                  </div>
                }
              >
                <div className="space-y-3">
                  {active.assessment.breakdown.map((b) => (
                    <div key={b.factor} className="space-y-1 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-ink">
                          {b.factor} {!b.available && <span className="text-[10px] text-warn">(Evidence Unavailable)</span>}
                        </span>
                        <span className="tnum font-mono text-cyan">{b.points} / {b.weight}</span>
                      </div>
                      <ProgressBar
                        value={Math.round((b.points / b.weight) * 100)}
                        tone={!b.available ? "brand" : b.points >= b.weight * 0.7 ? "crit" : b.points > 0 ? "warn" : "ok"}
                        label={b.factor}
                      />
                      <p className="text-[11px] text-muted">{b.detail}</p>
                    </div>
                  ))}
                </div>
              </SectionCard>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <SectionCard title="Score Drivers & Remediation" icon={<ShieldCheck className="h-4 w-4" />}>
                  <div className="space-y-3 text-xs">
                    <div>
                      <p className="font-semibold text-ink">Reasons Behind Score</p>
                      <ul className="mt-1 space-y-1 text-muted">
                        {active.assessment.reasons.map((r, i) => <li key={i}>• {r}</li>)}
                      </ul>
                    </div>
                    <div>
                      <p className="font-semibold text-ok">Recommended Remediation</p>
                      <ul className="mt-1 space-y-1 text-muted">
                        {active.assessment.recommendations.map((r, i) => <li key={i}>• {r}</li>)}
                      </ul>
                    </div>
                    {active.assessment.unavailable_evidence.length > 0 && (
                      <div className="rounded-lg border border-warn/30 bg-warn/10 p-2.5 text-[11px] text-warn">
                        <div className="flex items-center gap-1.5 font-semibold">
                          <AlertTriangle className="h-3.5 w-3.5" />
                          Unavailable Evidence
                        </div>
                        <ul className="mt-1 space-y-0.5">
                          {active.assessment.unavailable_evidence.map((u, i) => <li key={i}>• {u}</li>)}
                        </ul>
                      </div>
                    )}
                  </div>
                </SectionCard>

                <SectionCard title="Risk Score History" subtitle="Historical trend for selected endpoint">
                  <div className="h-[220px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart
                        data={active.endpoint.risk_history.map((h) => ({
                          time: new Date(h.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
                          score: h.score,
                        }))}
                        margin={{ top: 10, right: 8, left: -20, bottom: 0 }}
                      >
                        <CartesianGrid stroke="var(--color-line)" strokeDasharray="2 4" vertical={false} />
                        <XAxis dataKey="time" tick={{ fill: "var(--color-faint)", fontSize: 10 }} axisLine={false} tickLine={false} />
                        <YAxis domain={[0, 100]} tick={{ fill: "var(--color-faint)", fontSize: 10 }} axisLine={false} tickLine={false} />
                        <Tooltip contentStyle={{ background: "var(--color-elevated)", border: "1px solid var(--color-line)", borderRadius: 8, fontSize: 12 }} />
                        <Line type="monotone" dataKey="score" stroke="var(--color-cyan)" strokeWidth={2} dot={{ r: 3 }} />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </SectionCard>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
