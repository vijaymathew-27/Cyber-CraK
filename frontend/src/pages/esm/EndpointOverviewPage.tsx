import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Bug,
  ClipboardCheck,
  Laptop,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Siren,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { esmApi } from "../../services/esmApi";
import { EndpointStatusBadge, EsmModeBar, formatRelative, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge, RiskBadge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { KpiCard } from "../../components/ui/KpiCard";

const STATUS_COLORS: Record<string, string> = {
  Protected: "var(--color-ok)",
  Monitoring: "var(--color-cyan)",
  Warning: "var(--color-warn)",
  Critical: "var(--color-crit)",
  Offline: "var(--color-faint)",
};

const RISK_COLORS: Record<string, string> = {
  Low: "var(--color-ok)",
  Moderate: "var(--color-warn)",
  High: "#f97316",
  Critical: "var(--color-crit)",
};

const OS_COLORS = ["var(--color-brand)", "var(--color-cyan)", "var(--color-highlight)"];

export function EndpointOverviewPage() {
  const { mode, livePushEvents } = useEsm();
  const query = useQuery({
    queryKey: ["esm-overview", mode],
    queryFn: () => esmApi.overview(mode),
    refetchInterval: mode === "LIVE" ? 15000 : false,
  });

  const data = query.data;
  const m = data?.metrics;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management"
        title="Endpoint Overview"
        subtitle="Unified posture across registered Windows, Linux, and macOS endpoints, risk scoring, compliance, and cross-channel correlation."
        actions={
          <div className="flex flex-wrap gap-2">
            <Link to="/esm/inventory">
              <Button variant="primary" size="sm">
                <Laptop className="h-3.5 w-3.5" />
                Manage Inventory
              </Button>
            </Link>
            <Link to="/esm/assistant">
              <Button variant="secondary" size="sm">
                Ask AI Assistant
              </Button>
            </Link>
          </div>
        }
      />

      <EsmModeBar lastSnapshotAt={data?.last_snapshot_at} />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7">
        <KpiCard label="Registered" value={m?.total_endpoints ?? "—"} icon={Laptop} tone="brand" to="/esm/inventory" />
        <KpiCard label="Active Now" value={m?.active_endpoints ?? "—"} icon={Radio} tone="ok" to="/esm/monitoring" />
        <KpiCard label="Needs Attention" value={m?.devices_requiring_attention ?? "—"} icon={AlertTriangle} tone="warn" to="/esm/risk" />
        <KpiCard label="Critical Incidents" value={m?.critical_incidents ?? "—"} icon={Siren} tone="crit" to="/esm/incidents" />
        <KpiCard label="Vulnerable" value={m?.vulnerable_endpoints ?? "—"} icon={Bug} tone="crit" to="/esm/vulnerabilities" />
        <KpiCard
          label="Compliance"
          value={m ? `${m.compliance_percentage}%` : "—"}
          icon={ClipboardCheck}
          tone="cyan"
          progress={m?.compliance_percentage ?? 0}
          to="/esm/compliance"
        />
        <KpiCard
          label="Security Events"
          value={m ? m.realtime_event_count + (mode === "LIVE" ? livePushEvents.filter((e) => e.data_mode === "LIVE").length : 0) : "—"}
          icon={Activity}
          tone="brand"
          to="/esm/threats"
        />
      </div>

      {/* Status indicators strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {(data?.status_distribution ?? []).map((item) => (
          <Link
            key={item.name}
            to="/esm/inventory"
            className="glass-card flex items-center justify-between rounded-xl border border-line px-4 py-3 transition hover:border-line-strong"
          >
            <EndpointStatusBadge status={item.name} />
            <span className="tnum text-xl font-semibold text-ink">{item.value}</span>
          </Link>
        ))}
      </div>

      {data && data.metrics.total_endpoints === 0 && (
        <div className="rounded-xl border border-line bg-panel p-8 text-center">
          <ShieldCheck className="mx-auto h-9 w-9 text-cyan" />
          <h3 className="mt-3 text-base font-semibold text-ink">No endpoints enrolled in {mode} mode yet</h3>
          <p className="mx-auto mt-1 max-w-lg text-xs text-muted">
            {mode === "LIVE"
              ? "LIVE mode strictly displays authenticated endpoints. Register a device in Device Inventory to issue a one-time agent enrollment token, or switch to Demo Mode to inspect simulated telemetry."
              : "Switch mode or register an endpoint to begin monitoring."}
          </p>
          <div className="mt-4 flex justify-center gap-2">
            <Link to="/esm/inventory">
              <Button variant="primary" size="sm">Register Endpoint</Button>
            </Link>
          </div>
        </div>
      )}

      {/* Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <SectionCard title="Device Status Distribution" subtitle="Real-time posture across registered hosts" icon={<ShieldCheck className="h-4 w-4" />}>
          <div className="h-[220px]">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={data?.status_distribution ?? []} dataKey="value" nameKey="name" innerRadius={52} outerRadius={80} paddingAngle={3}>
                  {(data?.status_distribution ?? []).map((entry) => (
                    <Cell key={entry.name} fill={STATUS_COLORS[entry.name] ?? "var(--color-faint)"} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ background: "var(--color-elevated)", border: "1px solid var(--color-line)", borderRadius: 8, fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </SectionCard>

        <SectionCard title="Operating System Mix" subtitle="Windows, Linux, and macOS fleet share" icon={<Laptop className="h-4 w-4" />}>
          <div className="h-[220px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.os_distribution ?? []} margin={{ top: 10, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid stroke="var(--color-line)" strokeDasharray="2 4" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: "var(--color-faint)", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: "var(--color-faint)", fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ background: "var(--color-elevated)", border: "1px solid var(--color-line)", borderRadius: 8, fontSize: 12 }} />
                <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                  {(data?.os_distribution ?? []).map((entry, idx) => (
                    <Cell key={entry.name} fill={OS_COLORS[idx % OS_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </SectionCard>

        <SectionCard title="Risk Distribution" subtitle="Documented 0–100 scoring tiers" icon={<ShieldAlert className="h-4 w-4" />}>
          <div className="h-[220px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.risk_distribution ?? []} margin={{ top: 10, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid stroke="var(--color-line)" strokeDasharray="2 4" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: "var(--color-faint)", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: "var(--color-faint)", fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ background: "var(--color-elevated)", border: "1px solid var(--color-line)", borderRadius: 8, fontSize: 12 }} />
                <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                  {(data?.risk_distribution ?? []).map((entry) => (
                    <Cell key={entry.name} fill={RISK_COLORS[entry.name] ?? "var(--color-faint)"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </SectionCard>
      </div>

      {/* Incidents & Timeline */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <SectionCard
          title="Recent Security Incidents"
          subtitle="Correlated multi-channel and endpoint incidents"
          icon={<Siren className="h-4 w-4" />}
          action={<Link to="/esm/incidents" className="text-xs text-cyan hover:underline">View all</Link>}
        >
          {(data?.recent_incidents?.length ?? 0) === 0 ? (
            <p className="py-8 text-center text-xs text-muted">No active incidents in {mode} mode.</p>
          ) : (
            <div className="space-y-3">
              {data!.recent_incidents.map((inc) => (
                <Link
                  key={inc.incident_id}
                  to="/esm/incidents"
                  className="block rounded-lg border border-line bg-canvas/50 p-3 transition hover:border-line-strong"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-cyan">{inc.incident_id}</span>
                    <div className="flex items-center gap-1.5">
                      <RiskBadge level={inc.severity} />
                      <Badge tone="neutral">{inc.status}</Badge>
                    </div>
                  </div>
                  <p className="mt-1.5 text-sm font-medium text-ink">{inc.title}</p>
                  <p className="mt-1 text-xs text-muted line-clamp-2">{inc.summary}</p>
                </Link>
              ))}
            </div>
          )}
        </SectionCard>

        <SectionCard
          title="Security Activity Timeline"
          subtitle="Latest telemetry events and notifications"
          icon={<Activity className="h-4 w-4" />}
          action={<Link to="/esm/timeline" className="text-xs text-cyan hover:underline">Full timeline</Link>}
        >
          {(data?.recent_events?.length ?? 0) === 0 ? (
            <p className="py-8 text-center text-xs text-muted">No security events recorded in {mode} mode.</p>
          ) : (
            <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
              {data!.recent_events.map((ev) => (
                <div key={ev.event_id} className="flex items-start justify-between gap-3 rounded-lg border border-line/70 bg-canvas/40 px-3 py-2.5 text-xs">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <RiskBadge level={ev.severity} />
                      <span className="font-mono text-[10px] text-faint">{ev.endpoint_id}</span>
                      <span className="text-[10px] text-faint">· {ev.category}</span>
                    </div>
                    <p className="mt-1 font-medium text-ink">{ev.title}</p>
                  </div>
                  <span className="shrink-0 text-[10px] text-faint">{formatRelative(ev.timestamp)}</span>
                </div>
              ))}
            </div>
          )}
        </SectionCard>
      </div>
    </div>
  );
}
