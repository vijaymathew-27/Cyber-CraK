import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Link2, Radar, RefreshCw, ShieldAlert } from "lucide-react";
import { esmApi } from "../../services/esmApi";
import { EsmModeBar, RiskScoreBadge, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge, RiskBadge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { useToast } from "../../components/ui/Toast";

export function ThreatDetectionPage() {
  const { mode } = useEsm();
  const qc = useQueryClient();
  const toast = useToast();

  const [severity, setSeverity] = useState("ALL");
  const [category, setCategory] = useState("ALL");
  const [correlating, setCorrelating] = useState(false);

  const eventsQuery = useQuery({
    queryKey: ["esm-events", mode, severity, category],
    queryFn: () => esmApi.events(mode, { severity, category }),
  });

  const corrQuery = useQuery({
    queryKey: ["esm-correlations", mode],
    queryFn: () => esmApi.correlations(mode),
  });

  const handleAck = async (eventId: string) => {
    try {
      await esmApi.acknowledgeEvent(eventId);
      qc.invalidateQueries({ queryKey: ["esm-events"] });
      toast.success("Event acknowledged", `${eventId} marked reviewed`);
    } catch (err) {
      toast.error("Failed", err instanceof Error ? err.message : "Error");
    }
  };

  const handleEvaluateCorrelation = async () => {
    setCorrelating(true);
    try {
      const targetMode = mode === "DEMO" ? "DEMO" : "LIVE";
      const res = await esmApi.evaluateCorrelations(targetMode);
      qc.invalidateQueries({ queryKey: ["esm-correlations"] });
      toast.info(
        "Correlation complete",
        `${res.newly_correlated} new cross-channel correlation(s) identified in ${targetMode} mode.`,
      );
    } catch (err) {
      toast.error("Correlation failed", err instanceof Error ? err.message : "Error");
    } finally {
      setCorrelating(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management · Cross-Channel USP"
        title="Threat Detection & Correlation"
        subtitle="Inspect endpoint detections and correlate indicators with CyberCraK Email, URL, IP, SMS, Caller, and Threat Map intelligence."
        actions={
          <Button variant="primary" size="sm" onClick={handleEvaluateCorrelation} loading={correlating}>
            <RefreshCw className="h-3.5 w-3.5" />
            Run Cross-Channel Correlation
          </Button>
        }
      />

      <EsmModeBar />

      {/* Cross-Channel Correlation Highlights */}
      <SectionCard
        title="Cross-Channel Threat Correlations"
        subtitle="CyberCraK correlates endpoint telemetry against Email, URL, IP, SMS, Caller & Map evidence"
        icon={<Link2 className="h-4 w-4" />}
      >
        <div className="mb-3 rounded-lg border border-cyan/25 bg-cyan/5 px-3 py-2 text-[11px] text-muted">
          <strong className="text-cyan">Evidence Standard:</strong>{" "}
          {corrQuery.data?.caveat ?? "Related indicators prioritize investigation but do not automatically prove compromise."}
        </div>

        {(corrQuery.data?.correlations?.length ?? 0) === 0 ? (
          <p className="py-8 text-center text-xs text-muted">No cross-channel correlations recorded in {mode} mode yet.</p>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {corrQuery.data!.correlations.map((c) => (
              <div key={c.correlation_id} className="space-y-3 rounded-xl border border-line bg-canvas/50 p-4 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <span className="font-mono text-[10px] text-cyan">{c.correlation_id} · {c.indicator_type}</span>
                    <h4 className="mt-0.5 text-sm font-semibold text-ink">{c.title}</h4>
                  </div>
                  <RiskScoreBadge score={Math.round(c.confidence * 100)} category={c.risk_level} />
                </div>
                <div className="rounded-lg border border-line/70 bg-panel/60 px-2.5 py-1.5 font-mono text-[11px] text-cyan">
                  Indicator: {c.indicator_value}
                </div>
                <div className="space-y-1.5">
                  {c.channels.map((ch, idx) => (
                    <div key={idx} className="flex items-start justify-between gap-2 rounded border border-line/60 bg-canvas px-2.5 py-1.5">
                      <div>
                        <span className="font-semibold text-ink">{ch.channel}</span>
                        <p className="text-muted">{ch.summary}</p>
                      </div>
                      <span className="shrink-0 font-mono text-[10px] text-faint">{ch.source_id}</span>
                    </div>
                  ))}
                </div>
                <p className="text-muted">{c.ai_assessment}</p>
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line/60 pt-2 text-[10px] text-faint">
                  <span>Confidence: {Math.round(c.confidence * 100)}% · Endpoints: {c.affected_endpoints.join(", ")}</span>
                  {c.linked_incident_id && <Badge tone="crit">Incident: {c.linked_incident_id}</Badge>}
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-line bg-panel/70 p-3">
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink">
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <select value={category} onChange={(e) => setCategory(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink">
          <option value="ALL">All Categories</option>
          <option value="MALICIOUS_DOMAIN">Malicious Domain</option>
          <option value="MALWARE_INDICATOR">Malware Indicator</option>
          <option value="UNUSUAL_LOGIN">Unusual Login</option>
          <option value="CONFIG_CHANGE">Config Change</option>
          <option value="SERVICE_FAILURE">Service Failure</option>
          <option value="UNAUTHORIZED_SOFTWARE">Unauthorized Software</option>
          <option value="SUSPICIOUS_APP">Suspicious Activity</option>
        </select>
      </div>

      {/* Threat Events List */}
      <SectionCard title={`Detected Events (${eventsQuery.data?.events?.length ?? 0})`} icon={<Radar className="h-4 w-4" />}>
        {(eventsQuery.data?.events?.length ?? 0) === 0 ? (
          <div className="py-10 text-center text-xs text-muted">
            <ShieldAlert className="mx-auto mb-2 h-8 w-8 text-faint" />
            No detections match your current mode and filter criteria.
          </div>
        ) : (
          <div className="space-y-3">
            {eventsQuery.data!.events.map((ev) => (
              <div key={ev.event_id} className="rounded-xl border border-line bg-canvas/50 p-4 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <RiskBadge level={ev.severity} />
                    <span className="font-mono text-cyan">{ev.event_id}</span>
                    <Badge tone="neutral">{ev.endpoint_id}</Badge>
                    <Badge tone="brand">{ev.category.replace(/_/g, " ")}</Badge>
                    <Badge tone={ev.data_mode === "LIVE" ? "ok" : "warn"}>{ev.data_mode}</Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] text-faint">{new Date(ev.timestamp).toLocaleString()}</span>
                    {ev.acknowledged ? (
                      <Badge tone="ok"><Check className="h-3 w-3" /> Acknowledged</Badge>
                    ) : (
                      <Button variant="secondary" size="sm" onClick={() => handleAck(ev.event_id)}>
                        Acknowledge
                      </Button>
                    )}
                  </div>
                </div>
                <p className="mt-2 text-sm font-semibold text-ink">{ev.title}</p>
                <p className="mt-1 text-muted">{ev.explanation}</p>
                <p className="mt-1.5 text-[11px] text-cyan">Recommended Action: <span className="text-ink">{ev.recommended_action}</span></p>
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}
