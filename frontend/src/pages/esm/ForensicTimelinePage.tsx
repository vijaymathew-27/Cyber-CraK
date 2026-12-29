import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Clock, Download } from "lucide-react";
import { esmApi } from "../../services/esmApi";
import { EsmModeBar, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge, RiskBadge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";

export function ForensicTimelinePage() {
  const { mode } = useEsm();
  const [deviceId, setDeviceId] = useState("ALL");
  const [eventType, setEventType] = useState("ALL");
  const [severity, setSeverity] = useState("ALL");
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");

  const endpointsQuery = useQuery({
    queryKey: ["esm-endpoints", mode],
    queryFn: () => esmApi.endpoints(mode),
  });

  const timelineQuery = useQuery({
    queryKey: ["esm-timeline", mode, deviceId, eventType, severity, fromDate, toDate],
    queryFn: () => esmApi.timeline(mode, { device_id: deviceId, event_type: eventType, severity, from: fromDate || undefined, to: toDate || undefined }),
  });

  const entries = timelineQuery.data?.entries ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management"
        title="Endpoint Forensic Timeline"
        subtitle="Chronological investigation trail covering endpoint enrollment, alerts, vulnerabilities, patch approvals, correlations, and response actions."
        actions={
          <a href={esmApi.exportTimelineUrl(mode)} download>
            <Button variant="primary" size="sm">
              <Download className="h-3.5 w-3.5" />
              Export Investigation Report (JSON)
            </Button>
          </a>
        }
      />

      <EsmModeBar />

      {/* Filters */}
      <div className="grid grid-cols-1 gap-2.5 rounded-xl border border-line bg-panel/70 p-3 sm:grid-cols-2 lg:grid-cols-5 text-xs">
        <select value={deviceId} onChange={(e) => setDeviceId(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-ink">
          <option value="ALL">All Endpoints</option>
          {(endpointsQuery.data?.endpoints ?? []).map((ep) => (
            <option key={ep.device_id} value={ep.device_id}>{ep.device_name} ({ep.device_id})</option>
          ))}
        </select>
        <select value={eventType} onChange={(e) => setEventType(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-ink">
          <option value="ALL">All Event Types</option>
          <option value="ENDPOINT_REGISTERED">Endpoint Registered</option>
          <option value="LOGIN_EVENT">Login Event</option>
          <option value="SECURITY_ALERT">Security Alert</option>
          <option value="SOFTWARE_CHANGE">Software Change</option>
          <option value="VULNERABILITY_DETECTED">Vulnerability Detected</option>
          <option value="CORRELATION_MATCH">Correlation Match</option>
          <option value="PATCH_AUTHORIZATION">Patch Authorization</option>
          <option value="INCIDENT_CREATED">Incident Created</option>
          <option value="ADMIN_ACTION">Admin Action</option>
        </select>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-ink">
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <input type="date" value={fromDate} onChange={(e) => setFromDate(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-ink" aria-label="From date" />
        <input type="date" value={toDate} onChange={(e) => setToDate(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-ink" aria-label="To date" />
      </div>

      <SectionCard title={`Chronological Events (${entries.length})`} icon={<Clock className="h-4 w-4" />}>
        {entries.length === 0 ? (
          <p className="py-10 text-center text-xs text-muted">No forensic timeline records match your filter criteria.</p>
        ) : (
          <ol className="relative space-y-3 border-l border-line pl-5">
            {entries.map((entry) => (
              <li key={entry.id} className="relative rounded-lg border border-line/70 bg-canvas/50 p-3.5 text-xs">
                <span className="absolute top-4 -left-[25px] h-2.5 w-2.5 rounded-full border-2 border-canvas bg-cyan" />
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <RiskBadge level={entry.severity} />
                    <Badge tone="brand">{entry.event_type.replace(/_/g, " ")}</Badge>
                    {entry.endpoint_id && <span className="font-mono text-cyan">{entry.endpoint_id}</span>}
                    <Badge tone={entry.data_mode === "LIVE" ? "ok" : "warn"}>{entry.data_mode}</Badge>
                  </div>
                  <span className="font-mono text-[10px] text-faint">{new Date(entry.timestamp).toLocaleString()}</span>
                </div>
                <p className="mt-1.5 font-semibold text-ink">{entry.title}</p>
                <p className="mt-0.5 text-muted">{entry.description}</p>
                <p className="mt-1 text-[10px] text-faint">Actor: <span className="text-ink">{entry.actor}</span></p>
              </li>
            ))}
          </ol>
        )}
      </SectionCard>
    </div>
  );
}
