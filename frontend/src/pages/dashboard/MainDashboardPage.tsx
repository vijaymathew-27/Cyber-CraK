import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Laptop,
  Plug,
  RefreshCw,
  ShieldAlert,
  Siren,
  XCircle,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useAuth } from "../../components/auth/AuthContext";
import { useDataMode } from "../../context/DataModeContext";
import { authApi, type DashboardSummary } from "../../services/authApi";
import {
  DEMO_ANALYTICS,
  DEMO_ENDPOINTS,
  DEMO_INCIDENTS,
  DEMO_RECENT_EVENTS,
  DEMO_SNAPSHOT_TIME,
  getDemoDashboardMetrics,
} from "../../data/demoEnvironment";
import { InfoTip } from "../../components/ui/InfoTip";
import { Button } from "../../components/ui/Button";
import { CountUp } from "../../components/motion/CountUp";

const SEVERITY_TEXT: Record<string, string> = {
  CRITICAL: "text-crit",
  HIGH: "text-orange-400",
  MEDIUM: "text-warn",
  MODERATE: "text-warn",
  LOW: "text-ok",
};

export function MainDashboardPage() {
  const { user } = useAuth();
  const { mode, isDemo, markSynced } = useDataMode();
  const [liveSummary, setLiveSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadLive = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await authApi.dashboardSummary();
      setLiveSummary(data);
      markSynced();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reach backend services.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!isDemo) {
      loadLive();
    } else {
      setError(null);
    }
  }, [isDemo]);

  const demoMetrics = getDemoDashboardMetrics();
  const lastUpdated = isDemo
    ? new Date(DEMO_SNAPSHOT_TIME).toLocaleString()
    : liveSummary?.last_updated_at
      ? new Date(liveSummary.last_updated_at).toLocaleString()
      : "Not synced yet";

  // KPIs strictly from selected environment
  const kpis = isDemo
    ? [
        { label: "Total Security Events", value: demoMetrics.total_events, hint: "Across IP, email, SMS & caller", icon: Activity, tone: "text-cyan" },
        { label: "High-Risk Events", value: demoMetrics.high_risk_events, hint: "High & critical priority", icon: ShieldAlert, tone: "text-crit" },
        { label: "Active Incidents", value: demoMetrics.active_incidents, hint: "Open or investigating", icon: Siren, tone: "text-warn" },
        { label: "Monitored Endpoints", value: demoMetrics.monitored_endpoints, hint: `${demoMetrics.endpoints_protected} protected · ${demoMetrics.endpoints_critical} critical`, icon: Laptop, tone: "text-highlight" },
        { label: "Connected Integrations", value: `${liveSummary?.integrations.connected_count ?? demoMetrics.connected_integrations}/${liveSummary?.integrations.total_count ?? demoMetrics.total_integrations}`, hint: "Server API keys configured", icon: Plug, tone: "text-ok" },
      ]
    : [
        { label: "Total Security Events", value: liveSummary ? liveSummary.metrics.threat_events : "—", hint: "Verified non-test events", icon: Activity, tone: "text-cyan" },
        { label: "High-Risk Events", value: liveSummary?.metrics.high_risk_alerts ?? "—", hint: "High & critical alerts", icon: ShieldAlert, tone: "text-crit" },
        { label: "Active Incidents", value: liveSummary?.metrics.open_incidents ?? "—", hint: "Unresolved incidents", icon: Siren, tone: "text-warn" },
        { label: "Monitored Endpoints", value: "0", hint: "Live agents reporting", icon: Laptop, tone: "text-highlight" },
        { label: "Connected Integrations", value: liveSummary ? `${liveSummary.integrations.connected_count}/${liveSummary.integrations.total_count}` : "—", hint: "Configured backend sources", icon: Plug, tone: "text-ok" },
      ];

  const integrationsList = liveSummary?.integrations.items ?? [
    { id: "ipinfo", name: "IPinfo Geolocation", configured: false },
    { id: "abuseipdb", name: "AbuseIPDB Reputation", configured: false },
    { id: "virustotal", name: "VirusTotal Scanning", configured: false },
    { id: "gemini", name: "Gemini AI Assistant", configured: false },
    { id: "twilio", name: "Twilio SMS", configured: false },
    { id: "smtp", name: "SMTP Email Alerts", configured: false },
  ];

  // Fetch real integration config silently in demo mode too so status is always honest
  useEffect(() => {
    authApi
      .dashboardSummary()
      .then((res) => setLiveSummary(res))
      .catch(() => {});
  }, []);

  const hasLiveData = Boolean(
    liveSummary && (liveSummary.metrics.threat_events > 0 || (liveSummary.metrics.open_incidents ?? 0) > 0),
  );

  return (
    <div className="space-y-6">
      {/* Top section */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
        <div>
          <p className="text-xs text-muted">
            {mode === "DEMO" ? "Demo Environment" : "Live Environment"} · {user?.role_label ?? "Analyst"}
          </p>
          <h1 className="mt-1 text-xl font-semibold tracking-tight text-ink">
            Welcome back, {user?.full_name ?? "Analyst"}
          </h1>
          <p className="mt-1 text-xs text-muted">
            {isDemo
              ? "Exploring a coherent synthetic dataset across all CyberKill modules. Switch to Live Mode in the header to view connected data sources."
              : "Connected directly to CyberKill backend services. Zero synthetic records are shown in this environment."}
          </p>
        </div>

        <div className="flex items-center gap-3 text-xs">
          <span className="text-faint">Updated {lastUpdated}</span>
          {!isDemo && (
            <Button variant="ghost" size="sm" onClick={loadLive} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Sync
            </Button>
          )}
        </div>
      </div>

      {error && !isDemo && (
        <div className="rounded-lg border border-crit/35 bg-crit/10 px-4 py-3 text-xs text-crit">
          {error}
        </div>
      )}

      {/* KPI Row — 5 balanced metrics */}
      <section aria-label="Key security metrics" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {kpis.map((k) => {
          const Icon = k.icon;
          return (
            <div
              key={k.label}
              className="rounded-lg border border-line bg-panel p-4 transition-colors duration-200 hover:border-line-strong"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11.5px] font-medium text-muted">{k.label}</span>
                <Icon className={`h-4 w-4 shrink-0 ${k.tone}`} />
              </div>
              <div className="mt-2.5 text-2xl font-semibold tracking-tight text-ink tnum">
                {typeof k.value === "number" ? <CountUp value={k.value} /> : k.value}
              </div>
              <div className="mt-1 text-[11px] text-faint">{k.hint}</div>
            </div>
          );
        })}
      </section>

      {/* Middle Section: Trend, Category Distribution, Endpoint Health */}
      {isDemo ? (
        <section className="grid gap-4 lg:grid-cols-12">
          {/* Security Activity Trend */}
          <div className="rounded-lg border border-line bg-panel p-5 lg:col-span-6">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h2 className="flex items-center gap-1.5 text-sm font-semibold text-ink">
                  Security Activity Trend
                  <InfoTip text="Daily count of synthetic security events and high-risk alerts over the last 14 days." />
                </h2>
                <p className="text-[11px] text-faint">Last 14 days · synthetic sample</p>
              </div>
              <Link to="/analytics" className="text-xs font-medium text-cyan hover:underline">
                Full analytics
              </Link>
            </div>
            <div className="h-[230px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={DEMO_ANALYTICS.activity_trend} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="ckTotal" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.01} />
                    </linearGradient>
                    <linearGradient id="ckHigh" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a3c" vertical={false} />
                  <XAxis dataKey="date" tick={{ fill: "#64758b", fontSize: 10 }} tickLine={false} axisLine={false} />
                  <YAxis tick={{ fill: "#64758b", fontSize: 10 }} tickLine={false} axisLine={false} />
                  <Tooltip
                    contentStyle={{ background: "#141f31", border: "1px solid #2c3c54", borderRadius: 8, fontSize: 11 }}
                    labelStyle={{ color: "#e8eef6" }}
                  />
                  <Area type="monotone" dataKey="total" name="All Events" stroke="#06b6d4" strokeWidth={2} fill="url(#ckTotal)" />
                  <Area type="monotone" dataKey="high_risk" name="High Risk" stroke="#ef4444" strokeWidth={1.75} fill="url(#ckHigh)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Threat Category Distribution */}
          <div className="rounded-lg border border-line bg-panel p-5 lg:col-span-3">
            <h2 className="text-sm font-semibold text-ink">Threat Categories</h2>
            <p className="mb-4 text-[11px] text-faint">Events by module</p>
            <div className="h-[230px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={DEMO_ANALYTICS.category_distribution} layout="vertical" margin={{ top: 0, right: 12, left: 0, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a3c" horizontal={false} />
                  <XAxis type="number" tick={{ fill: "#64758b", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="category" width={62} tick={{ fill: "#93a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip
                    contentStyle={{ background: "#141f31", border: "1px solid #2c3c54", borderRadius: 8, fontSize: 11 }}
                  />
                  <Bar dataKey="count" name="Records" fill="#3b82f6" radius={[0, 4, 4, 0]} barSize={18} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Endpoint Health Summary */}
          <div className="rounded-lg border border-line bg-panel p-5 lg:col-span-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-ink">Endpoint Health</h2>
              <Link to="/esm" className="text-xs font-medium text-cyan hover:underline">
                View
              </Link>
            </div>
            <p className="mb-4 text-[11px] text-faint">{DEMO_ENDPOINTS.length} registered devices</p>
            <div className="space-y-3">
              {DEMO_ANALYTICS.endpoint_health_summary.map((item) => {
                const pct = Math.round((item.count / DEMO_ENDPOINTS.length) * 100);
                return (
                  <div key={item.status} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-muted">{item.status}</span>
                      <span className="font-medium text-ink tnum">
                        {item.count} <span className="text-faint">({pct}%)</span>
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface">
                      <div
                        className="h-full rounded-full"
                        style={{ width: `${pct}%`, backgroundColor: item.color }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="mt-4 border-t border-line pt-3">
              <ResponsiveContainer width="100%" height={46}>
                <BarChart data={DEMO_ANALYTICS.severity_distribution}>
                  <Bar dataKey="count" radius={[2, 2, 0, 0]}>
                    {DEMO_ANALYTICS.severity_distribution.map((s) => (
                      <Cell key={s.name} fill={s.color} />
                    ))}
                  </Bar>
                  <Tooltip
                    contentStyle={{ background: "#141f31", border: "1px solid #2c3c54", borderRadius: 6, fontSize: 10 }}
                  />
                </BarChart>
              </ResponsiveContainer>
              <p className="mt-1 text-[10.5px] text-faint">Severity distribution across demo records</p>
            </div>
          </div>
        </section>
      ) : (
        <section className="rounded-lg border border-dashed border-line-strong bg-panel p-8 text-center">
          <p className="text-sm font-semibold text-ink">
            {hasLiveData ? "Live telemetry active" : "No live security events received yet"}
          </p>
          <p className="mx-auto mt-1.5 max-w-lg text-xs leading-relaxed text-muted">
            {hasLiveData
              ? "Live mode is displaying verified counts returned by CyberKill backend services."
              : "Live Mode never fills dashboards with synthetic charts. Connect an external provider under Integrations, run an authorized IP/Email/SMS check, or enroll an endpoint agent to populate real data."}
          </p>
          <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
            <Link to="/integrations">
              <Button variant="primary" size="sm">
                <Plug className="h-3.5 w-3.5" />
                Configure Integrations
              </Button>
            </Link>
            <Link to="/ip">
              <Button variant="secondary" size="sm">Run IP Check</Button>
            </Link>
          </div>
        </section>
      )}

      {/* Bottom section: Recent Events table, Active Incidents, Integration Status */}
      <section className="grid gap-4 lg:grid-cols-12">
        {/* Recent Security Events */}
        <div className="overflow-hidden rounded-lg border border-line bg-panel lg:col-span-6">
          <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold text-ink">Recent Security Events</h2>
              <p className="text-[11px] text-faint">
                {isDemo ? "Synthetic events linked to incidents" : "Verified backend alerts"}
              </p>
            </div>
            <Link to="/threat-correlation" className="text-xs font-medium text-cyan hover:underline">
              Correlations
            </Link>
          </div>
          {isDemo ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-line bg-surface text-[10.5px] font-medium uppercase tracking-wider text-faint">
                  <tr>
                    <th className="px-4 py-2.5">Event</th>
                    <th className="px-3 py-2.5">Source</th>
                    <th className="px-3 py-2.5">Severity</th>
                    <th className="px-4 py-2.5 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {DEMO_RECENT_EVENTS.slice(0, 6).map((ev) => (
                    <tr key={ev.id} className="transition hover:bg-ink/[0.02]">
                      <td className="px-4 py-2.5">
                        <Link to={ev.linked_route} className="font-medium text-ink hover:text-cyan">
                          {ev.title}
                        </Link>
                        <div className="mt-0.5 font-mono text-[10.5px] text-faint">{ev.indicator}</div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-muted">{ev.source}</td>
                      <td className={`whitespace-nowrap px-3 py-2.5 font-medium ${SEVERITY_TEXT[ev.severity] ?? "text-muted"}`}>
                        {ev.severity}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right text-muted">{ev.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : liveSummary && liveSummary.recent_alerts.length > 0 ? (
            <div className="divide-y divide-line px-5">
              {liveSummary.recent_alerts.map((a) => (
                <div key={a.id} className="py-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-ink">{a.title}</span>
                    <span className="text-[10.5px] text-faint">{new Date(a.created_at).toLocaleString()}</span>
                  </div>
                  {a.body && <p className="mt-0.5 text-muted">{a.body}</p>}
                </div>
              ))}
            </div>
          ) : (
            <div className="px-5 py-10 text-center text-xs text-faint">
              No live security events recorded yet.
            </div>
          )}
        </div>

        {/* Active Incidents */}
        <div className="rounded-lg border border-line bg-panel p-5 lg:col-span-3">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-ink">Active Incidents</h2>
            <Link to="/incidents" className="text-xs font-medium text-cyan hover:underline">
              Open queue
            </Link>
          </div>
          {isDemo ? (
            <div className="divide-y divide-line">
              {DEMO_INCIDENTS.filter((i) => i.status !== "RESOLVED").slice(0, 4).map((inc) => (
                <Link key={inc.id} to="/incidents" className="block py-2.5 transition hover:opacity-90">
                  <div className="flex items-center justify-between text-[10.5px]">
                    <span className="font-mono text-faint">{inc.id}</span>
                    <span className={`font-medium ${SEVERITY_TEXT[inc.severity]}`}>{inc.severity}</span>
                  </div>
                  <div className="mt-0.5 text-xs font-medium leading-snug text-ink">{inc.title}</div>
                  <div className="mt-0.5 text-[10.5px] text-faint">
                    {inc.event_source} · {inc.status}
                  </div>
                </Link>
              ))}
            </div>
          ) : (
            <div className="py-10 text-center text-xs text-faint">
              {liveSummary?.metrics.open_incidents
                ? `${liveSummary.metrics.open_incidents} open incident(s) in queue.`
                : "No active live incidents."}
            </div>
          )}
        </div>

        {/* Integration Status */}
        <div className="rounded-lg border border-line bg-panel p-5 lg:col-span-3">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-ink">Integrations</h2>
            <Link to="/integrations" className="inline-flex items-center gap-0.5 text-xs font-medium text-cyan hover:underline">
              Manage <ArrowRight className="h-3 w-3" />
            </Link>
          </div>
          <div className="divide-y divide-line">
            {integrationsList.map((item) => (
              <div key={item.id} className="flex items-center justify-between gap-2 py-2.5 text-xs">
                <span className="truncate text-muted">{item.name}</span>
                {item.configured ? (
                  <span className="inline-flex shrink-0 items-center gap-1 text-[10.5px] font-medium text-ok">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Connected
                  </span>
                ) : (
                  <span className="inline-flex shrink-0 items-center gap-1 text-[10.5px] text-faint">
                    <XCircle className="h-3.5 w-3.5" /> Not configured
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
