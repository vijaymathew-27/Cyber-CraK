import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowDown,
  ArrowRight,
  CheckCircle2,
  GitCompareArrows,
  HelpCircle,
  RefreshCw,
  Sparkles,
} from "lucide-react";
import { useDataMode } from "../../context/DataModeContext";
import { DEMO_CORRELATIONS, type DemoCorrelationChain } from "../../data/demoEnvironment";
import { esmApi, type EsmCorrelationRecord } from "../../services/esmApi";
import { InfoTip, TechnicalDetails } from "../../components/ui/InfoTip";
import { Button } from "../../components/ui/Button";
import { useAuth } from "../../components/auth/AuthContext";
import { useToast } from "../../components/ui/Toast";

export function ThreatCorrelationPage() {
  const { isDemo } = useDataMode();
  const { hasModule, isReadOnly } = useAuth();
  const toast = useToast();

  const [selectedId, setSelectedId] = useState<string>(DEMO_CORRELATIONS[0].id);
  const [liveItems, setLiveItems] = useState<EsmCorrelationRecord[]>([]);
  const [loading, setLoading] = useState(false);

  const canQueryEsm = hasModule("endpoint_security");

  const loadLive = async () => {
    if (!canQueryEsm) return;
    setLoading(true);
    try {
      const res = await esmApi.correlations("LIVE");
      setLiveItems(res.correlations);
    } catch (err) {
      toast.error("Could not load live correlations", err instanceof Error ? err.message : undefined);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!isDemo) loadLive();
  }, [isDemo, canQueryEsm]);

  const handleEvaluate = async () => {
    if (!canQueryEsm || isDemo) return;
    setLoading(true);
    try {
      const res = await esmApi.evaluateCorrelations("LIVE");
      toast.success("Correlation scan finished", `${res.newly_correlated} new correlation(s) detected.`);
      await loadLive();
    } catch (err) {
      toast.error("Scan failed", err instanceof Error ? err.message : undefined);
    } finally {
      setLoading(false);
    }
  };

  const activeChain: DemoCorrelationChain =
    DEMO_CORRELATIONS.find((c) => c.id === selectedId) ?? DEMO_CORRELATIONS[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight text-ink">
            <GitCompareArrows className="h-5 w-5 text-cyan" />
            Threat Correlation
            <InfoTip text="Connects related security alerts across emails, URLs, IPs, SMS messages, callers, and endpoints to help investigators see a larger incident." />
          </h1>
          <p className="mt-1 max-w-2xl text-xs text-muted">
            Connects related security alerts to help investigators understand a larger incident. Confirmed matches share exact technical indicators; possible associations are flagged separately.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {!isDemo && canQueryEsm && !isReadOnly && (
            <Button variant="primary" size="sm" onClick={handleEvaluate} disabled={loading}>
              <Sparkles className="h-3.5 w-3.5" />
              Run Correlation Check
            </Button>
          )}
          {!isDemo && canQueryEsm && (
            <Button variant="ghost" size="sm" onClick={loadLive} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            </Button>
          )}
        </div>
      </div>

      {isDemo ? (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Scenario selector */}
          <div className="space-y-2.5 lg:col-span-4">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-faint">
              Correlated Scenarios (Demo)
            </h2>
            {DEMO_CORRELATIONS.map((c) => {
              const active = c.id === activeChain.id;
              return (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => setSelectedId(c.id)}
                  className={`w-full cursor-pointer rounded-lg border p-4 text-left transition ${
                    active
                      ? "border-cyan/50 bg-raised"
                      : "border-line bg-panel hover:border-line-strong"
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-mono text-faint">{c.incident_id}</span>
                    <span className={c.risk_level === "CRITICAL" ? "font-medium text-crit" : "font-medium text-orange-400"}>
                      {c.risk_level}
                    </span>
                  </div>
                  <div className="mt-1 text-sm font-semibold text-ink">{c.title}</div>
                  <div className="mt-1 text-xs text-muted">
                    {c.steps.length} connected stages · {c.confidence}% confidence
                  </div>
                </button>
              );
            })}

            <div className="rounded-lg border border-line bg-surface p-4 text-[11.5px] leading-relaxed text-muted">
              <div className="mb-1.5 font-semibold text-ink">How CyberCraK Evaluates Links</div>
              <div className="flex items-center gap-1.5 text-ok">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                <span><strong>Confirmed match:</strong> exact shared IP, URL, domain, or phone number.</span>
              </div>
              <div className="mt-1.5 flex items-center gap-1.5 text-warn">
                <HelpCircle className="h-3.5 w-3.5 shrink-0" />
                <span><strong>Possible association:</strong> overlapping timing or theme; requires analyst review.</span>
              </div>
            </div>
          </div>

          {/* Connected event diagram / visual timeline */}
          <div className="space-y-4 lg:col-span-8">
            <div className="rounded-lg border border-line bg-panel p-5">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line pb-4">
                <div>
                  <p className="font-mono text-[11px] text-faint">
                    {activeChain.id} · Unified Incident {activeChain.incident_id}
                  </p>
                  <h2 className="mt-1 text-base font-semibold text-ink">{activeChain.title}</h2>
                  <p className="mt-1 text-xs leading-relaxed text-muted">{activeChain.summary}</p>
                </div>
                <Link to="/incidents">
                  <Button variant="secondary" size="sm">
                    Open Incident <ArrowRight className="h-3.5 w-3.5" />
                  </Button>
                </Link>
              </div>

              {/* Step-by-step connected visual chain */}
              <div className="mt-5 space-y-2">
                {activeChain.steps.map((st, idx) => (
                  <div key={st.step}>
                    <div className="rounded-lg border border-line bg-surface p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-cyan">0{st.step}.</span>
                          <span className="font-semibold text-ink">{st.channel}</span>
                          <span className="text-faint">· {st.timestamp}</span>
                        </div>
                        <span
                          className={`font-medium ${
                            st.relation === "CONFIRMED" ? "text-ok" : "text-warn"
                          }`}
                        >
                          {st.relation === "CONFIRMED" ? "Confirmed match" : "Possible association"}
                        </span>
                      </div>
                      <div className="mt-1 text-sm font-medium text-ink">{st.label}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-highlight">{st.indicator}</div>
                      <p className="mt-1.5 text-xs text-muted">{st.detail}</p>
                    </div>
                    {idx < activeChain.steps.length - 1 && (
                      <div className="flex justify-center py-1 text-faint">
                        <ArrowDown className="h-4 w-4" />
                      </div>
                    )}
                  </div>
                ))}
              </div>

              <div className="mt-5 rounded-lg border border-line bg-surface/60 p-4">
                <h3 className="text-xs font-semibold text-ink">Recommended Next Steps</h3>
                <ul className="mt-2 space-y-1.5 text-xs text-muted">
                  {activeChain.recommended_next_steps.map((s) => (
                    <li key={s}>• {s}</li>
                  ))}
                </ul>
                <p className="mt-3 border-t border-line pt-2.5 text-[11px] text-faint">
                  {activeChain.caveat}
                </p>
              </div>
            </div>
          </div>
        </div>
      ) : !canQueryEsm ? (
        <div className="rounded-lg border border-line bg-panel p-6 text-xs text-muted">
          Live cross-channel correlation requires Endpoint Security permission.
        </div>
      ) : liveItems.length === 0 ? (
        <div className="rounded-lg border border-dashed border-line-strong bg-panel p-10 text-center">
          <p className="text-sm font-semibold text-ink">No live correlations detected yet</p>
          <p className="mx-auto mt-1.5 max-w-md text-xs text-muted">
            Live Mode never shows synthetic chains. Switch to Demo Mode in the header to explore the connected cross-channel phishing scenario.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {liveItems.map((c) => (
            <div key={c.correlation_id} className="rounded-lg border border-line bg-panel p-5">
              <div className="flex items-center gap-2 text-xs">
                <span className="font-mono text-faint">{c.correlation_id}</span>
                <span className="font-medium text-warn">{c.risk_level}</span>
                <span className="text-faint">· {c.confidence}% confidence</span>
              </div>
              <h2 className="mt-1 text-sm font-semibold text-ink">{c.title}</h2>
              <p className="mt-1 text-xs text-muted">{c.ai_assessment}</p>
              <div className="mt-3">
                <TechnicalDetails title="Technical Details · Matching Evidence">
                  <div className="space-y-1.5">
                    {c.channels.map((ch, idx) => (
                      <div key={idx} className="text-[11px] text-muted">
                        <strong className="text-cyan">{ch.channel}</strong>: {ch.summary}
                      </div>
                    ))}
                    <p className="pt-1 text-[10.5px] text-faint">{c.caveat}</p>
                  </div>
                </TechnicalDetails>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
