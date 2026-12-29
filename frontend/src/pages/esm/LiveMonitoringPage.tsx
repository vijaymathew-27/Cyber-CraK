import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Cpu, Play, Radio, ShieldCheck, Terminal } from "lucide-react";
import { esmApi, type EsmSeverity } from "../../services/esmApi";
import { EndpointStatusBadge, EsmModeBar, formatRelative, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge, RiskBadge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { useToast } from "../../components/ui/Toast";

export function LiveMonitoringPage() {
  const { mode, sseStatus, livePushEvents } = useEsm();
  const qc = useQueryClient();
  const toast = useToast();

  const [simCategory, setSimCategory] = useState("MALICIOUS_DOMAIN");
  const [simSeverity, setSimSeverity] = useState<EsmSeverity>("HIGH");
  const [simulating, setSimulating] = useState(false);

  const endpointsQuery = useQuery({
    queryKey: ["esm-endpoints", mode],
    queryFn: () => esmApi.endpoints(mode),
    refetchInterval: mode === "LIVE" ? 10000 : false,
  });

  const eventsQuery = useQuery({
    queryKey: ["esm-events", mode],
    queryFn: () => esmApi.events(mode),
    refetchInterval: mode === "LIVE" ? 10000 : false,
  });

  const runDemoSim = async () => {
    setSimulating(true);
    try {
      await esmApi.simulateDemoEvent({
        category: simCategory,
        severity: simSeverity,
      });
      qc.invalidateQueries({ queryKey: ["esm-events"] });
      qc.invalidateQueries({ queryKey: ["esm-overview"] });
      toast.info("DEMO event emitted", "Streamed via SSE (isolated from LIVE mode)");
    } catch (err) {
      toast.error("Simulation blocked", err instanceof Error ? err.message : "Error");
    } finally {
      setSimulating(false);
    }
  };

  const endpoints = endpointsQuery.data?.endpoints ?? [];
  const mergedEvents = [
    ...livePushEvents.filter((e) => mode === "OFFLINE" || e.data_mode === mode),
    ...(eventsQuery.data?.events ?? []),
  ].filter((ev, idx, arr) => arr.findIndex((x) => x.event_id === ev.event_id) === idx);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management"
        title="Live Endpoint Monitoring"
        subtitle="Real-time SSE telemetry feed, host connectivity status, and Windows/Linux endpoint agent onboarding."
        meta={
          <Badge tone={sseStatus === "CONNECTED" ? "ok" : "warn"} dot>
            SSE Stream: {sseStatus}
          </Badge>
        }
      />

      <EsmModeBar />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <SectionCard title="Active Fleet Telemetry" subtitle="Authenticated agent heartbeat state" icon={<Radio className="h-4 w-4" />} className="lg:col-span-2">
          {endpoints.length === 0 ? (
            <div className="py-10 text-center text-xs text-muted">
              <Cpu className="mx-auto mb-2 h-8 w-8 text-faint" />
              No endpoints registered in {mode} mode. Enroll a Windows or Linux agent to stream real telemetry.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {endpoints.map((ep) => (
                <div key={ep.device_id} className="rounded-xl border border-line bg-canvas/50 p-3.5 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="font-semibold text-ink">{ep.device_name}</p>
                      <p className="font-mono text-[10px] text-faint">{ep.device_id} · {ep.os}</p>
                    </div>
                    <EndpointStatusBadge status={ep.status} />
                  </div>
                  <div className="mt-3 flex items-center justify-between text-[11px] text-muted">
                    <span>IP: <span className="font-mono text-ink">{ep.ip_address}</span></span>
                    <span>{ep.agent_connected ? `Active ${formatRelative(ep.last_active_at)}` : "Disconnected"}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </SectionCard>

        <SectionCard title="Agent Architecture" subtitle="Required for genuine OS inspection" icon={<Terminal className="h-4 w-4" />}>
          <div className="space-y-3 text-xs text-muted">
            <p>
              A web browser cannot inspect local processes, software packages, or firewall state directly. Connect real hosts using CyberCraK&apos;s authenticated agent endpoints:
            </p>
            <div className="space-y-1.5 rounded-lg border border-line bg-canvas p-3 font-mono text-[10px] text-cyan">
              <div>POST /api/v1/esm/agent/enroll</div>
              <div>POST /api/v1/esm/agent/heartbeat</div>
              <div>POST /api/v1/esm/agent/telemetry</div>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between rounded border border-line/70 px-2.5 py-1.5">
                <span className="text-ink">Windows 10/11 &amp; Server</span>
                <Badge tone="ok">Supported Spec</Badge>
              </div>
              <div className="flex items-center justify-between rounded border border-line/70 px-2.5 py-1.5">
                <span className="text-ink">Linux (Ubuntu/Debian/Fedora)</span>
                <Badge tone="ok">Supported Spec</Badge>
              </div>
              <div className="flex items-center justify-between rounded border border-line/70 px-2.5 py-1.5">
                <span className="text-ink">macOS (EndpointSecurity)</span>
                <Badge tone="cyan">Planned</Badge>
              </div>
            </div>
          </div>
        </SectionCard>
      </div>

      {mode === "DEMO" && (
        <SectionCard title="DEMO Telemetry Simulator" subtitle="Explicitly labeled simulation — never enters LIVE mode" icon={<Play className="h-4 w-4" />}>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <select value={simCategory} onChange={(e) => setSimCategory(e.target.value)} className="rounded-lg border border-line bg-canvas px-3 py-1.5 text-ink">
              <option value="MALICIOUS_DOMAIN">Malicious Domain Connection</option>
              <option value="MALWARE_INDICATOR">Malware Indicator</option>
              <option value="UNUSUAL_LOGIN">Unusual Login Activity</option>
              <option value="CONFIG_CHANGE">Unexpected Config Change</option>
              <option value="SERVICE_FAILURE">Security Service Failure</option>
              <option value="UNAUTHORIZED_SOFTWARE">Unauthorized Software Install</option>
            </select>
            <select value={simSeverity} onChange={(e) => setSimSeverity(e.target.value as EsmSeverity)} className="rounded-lg border border-line bg-canvas px-3 py-1.5 text-ink">
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
            <Button variant="secondary" size="sm" onClick={runDemoSim} loading={simulating}>
              Emit Simulated Event
            </Button>
          </div>
        </SectionCard>
      )}

      <SectionCard title={`Real-Time Event Stream (${mergedEvents.length})`} icon={<Activity className="h-4 w-4" />}>
        {mergedEvents.length === 0 ? (
          <div className="py-10 text-center text-xs text-muted">
            <ShieldCheck className="mx-auto mb-2 h-8 w-8 text-ok" />
            Waiting for telemetry events in {mode} mode.
          </div>
        ) : (
          <div className="max-h-[420px] space-y-2 overflow-y-auto pr-1">
            {mergedEvents.map((ev) => (
              <div key={ev.event_id} className="rounded-lg border border-line bg-canvas/50 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <RiskBadge level={ev.severity} />
                    <Badge tone={ev.data_mode === "LIVE" ? "ok" : "warn"}>{ev.data_mode}</Badge>
                    <span className="font-mono text-cyan">{ev.endpoint_id}</span>
                    <span className="text-faint">{ev.category}</span>
                  </div>
                  <span className="text-[10px] text-faint">{new Date(ev.timestamp).toLocaleTimeString()}</span>
                </div>
                <p className="mt-1.5 font-medium text-ink">{ev.title}</p>
                <p className="mt-0.5 text-muted">{ev.explanation}</p>
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}
