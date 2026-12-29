import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { BarChart3, Download, Plug, RefreshCw } from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useDataMode } from "../../context/DataModeContext";
import { DEMO_ANALYTICS } from "../../data/demoEnvironment";
import { authApi, type LiveReportsSummary } from "../../services/authApi";
import { Button } from "../../components/ui/Button";
import { InfoTip } from "../../components/ui/InfoTip";

export function AnalyticsPage() {
  const { isDemo } = useDataMode();
  const [range, setRange] = useState<"7d" | "14d">("14d");
  const [live, setLive] = useState<LiveReportsSummary | null>(null);
  const [loading, setLoading] = useState(false);

  const loadLive = async () => {
    setLoading(true);
    try {
      const res = await authApi.liveReportsSummary();
      setLive(res);
    } catch {
      /* handled silently with empty state */
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!isDemo) loadLive();
  }, [isDemo]);

  const trend =
    range === "7d"
      ? DEMO_ANALYTICS.activity_trend.slice(-7)
      : DEMO_ANALYTICS.activity_trend;

  const exportCsv = () => {
    if (!isDemo) return;
    const rows = [
      ["Date", "Total Events", "High Risk", "Incidents", "Endpoint Events"],
      ...trend.map((r) => [r.date, r.total, r.high_risk, r.incidents, r.endpoints]),
    ];
    const csv = rows.map((r) => r.join(",")).join("\n");
    const blob = new Blob([csv], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cybercrak-demo-analytics-${range}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const liveTotal = live
    ? live.counts.ip_analyses +
      live.counts.email_analyses +
      live.counts.sms_events +
      live.counts.caller_reports +
      live.counts.incidents_total +
      live.counts.threat_events
    : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight text-ink">
            <BarChart3 className="h-5 w-5 text-cyan" />
            Security Analytics
            <InfoTip text="Visualizes threat trends, severity breakdowns, country activity, and module usage for the currently selected data environment." />
          </h1>
          <p className="mt-1 text-xs text-muted">
            Tracks security event patterns across modules, severity tiers, and regions.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {isDemo ? (
            <>
              <div className="inline-flex rounded-md border border-line bg-surface p-0.5 text-xs">
                {(["7d", "14d"] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => setRange(r)}
                    className={`cursor-pointer rounded px-2.5 py-1 font-medium transition ${
                      range === r ? "bg-raised text-ink" : "text-muted hover:text-ink"
                    }`}
                  >
                    {r === "7d" ? "Last 7 Days" : "Last 14 Days"}
                  </button>
                ))}
              </div>
              <Button variant="secondary" size="sm" onClick={exportCsv}>
                <Download className="h-3.5 w-3.5" />
                Export CSV
              </Button>
            </>
          ) : (
            <Button variant="ghost" size="sm" onClick={loadLive} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          )}
        </div>
      </div>

      {isDemo ? (
        <div className="grid gap-4 lg:grid-cols-2">
          {/* Threat & Incident Trends */}
          <section className="rounded-lg border border-line bg-panel p-5 lg:col-span-2">
            <h2 className="text-sm font-semibold text-ink">Threat &amp; Incident Trends</h2>
            <p className="mb-4 text-[11px] text-faint">Daily synthetic activity ({range})</p>
            <div className="h-[280px]">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trend} margin={{ top: 4, right: 12, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="anTotal" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.01} />
                    </linearGradient>
                    <linearGradient id="anEndp" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.22} />
                      <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a3c" vertical={false} />
                  <XAxis dataKey="date" tick={{ fill: "#64758b", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fill: "#64758b", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "#141f31", border: "1px solid #2c3c54", borderRadius: 8, fontSize: 11 }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Area type="monotone" dataKey="total" name="Total Events" stroke="#06b6d4" strokeWidth={2} fill="url(#anTotal)" />
                  <Area type="monotone" dataKey="endpoints" name="Endpoint Alerts" stroke="#3b82f6" strokeWidth={1.75} fill="url(#anEndp)" />
                  <Area type="monotone" dataKey="high_risk" name="High Risk" stroke="#ef4444" strokeWidth={1.75} fillOpacity={0} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* Category Distribution */}
          <section className="rounded-lg border border-line bg-panel p-5">
            <h2 className="text-sm font-semibold text-ink">Category Distribution</h2>
            <p className="mb-4 text-[11px] text-faint">Volume across CyberCraK modules</p>
            <div className="h-[240px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={DEMO_ANALYTICS.category_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a3c" vertical={false} />
                  <XAxis dataKey="category" tick={{ fill: "#93a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fill: "#64758b", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "#141f31", border: "1px solid #2c3c54", borderRadius: 8, fontSize: 11 }} />
                  <Bar dataKey="count" name="Records" fill="#3b82f6" radius={[4, 4, 0, 0]} barSize={32} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* Severity Breakdown */}
          <section className="rounded-lg border border-line bg-panel p-5">
            <h2 className="text-sm font-semibold text-ink">Incident Severity Analysis</h2>
            <p className="mb-4 text-[11px] text-faint">Distribution by risk tier</p>
            <div className="h-[240px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={DEMO_ANALYTICS.severity_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a3c" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: "#93a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fill: "#64758b", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "#141f31", border: "1px solid #2c3c54", borderRadius: 8, fontSize: 11 }} />
                  <Bar dataKey="count" name="Events" radius={[4, 4, 0, 0]} barSize={36}>
                    {DEMO_ANALYTICS.severity_distribution.map((s) => (
                      <Cell key={s.name} fill={s.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* Country-Level Activity */}
          <section className="rounded-lg border border-line bg-panel p-5">
            <h2 className="text-sm font-semibold text-ink">Country-Level Activity</h2>
            <p className="mb-4 text-[11px] text-faint">Approximate origin counts from demo IPs</p>
            <div className="space-y-3">
              {DEMO_ANALYTICS.country_activity.map((c) => {
                const max = 12;
                return (
                  <div key={c.country} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-ink">{c.country}</span>
                      <span className="text-muted tnum">
                        {c.events} events · <span className="text-crit">{c.high_risk} high-risk</span>
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface">
                      <div className="h-full rounded-full bg-cyan" style={{ width: `${Math.min(100, (c.events / max) * 100)}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {/* Module Activity */}
          <section className="rounded-lg border border-line bg-panel p-5">
            <h2 className="text-sm font-semibold text-ink">Module Activity</h2>
            <p className="mb-4 text-[11px] text-faint">Checks performed vs. alerts raised</p>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-line text-[10.5px] uppercase tracking-wider text-faint">
                  <tr>
                    <th className="py-2">Module</th>
                    <th className="py-2 text-right">Checks</th>
                    <th className="py-2 text-right">Alerts</th>
                    <th className="py-2 text-right">Alert Rate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {DEMO_ANALYTICS.module_activity.map((m) => (
                    <tr key={m.module}>
                      <td className="py-2.5 font-medium text-ink">{m.module}</td>
                      <td className="py-2.5 text-right text-muted tnum">{m.checks}</td>
                      <td className="py-2.5 text-right text-warn tnum">{m.alerts}</td>
                      <td className="py-2.5 text-right text-faint tnum">
                        {Math.round((m.alerts / m.checks) * 100)}%
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : liveTotal === 0 ? (
        <div className="rounded-lg border border-dashed border-line-strong bg-panel p-10 text-center">
          <p className="text-sm font-semibold text-ink">No live analytics data available</p>
          <p className="mx-auto mt-1.5 max-w-lg text-xs text-muted">
            Live Mode charts appear only after real checks, incidents, or endpoint telemetry are recorded. Switch to Demo Mode in the top header to explore synthetic trend charts.
          </p>
          <Link to="/integrations" className="mt-4 inline-block">
            <Button variant="primary" size="sm">
              <Plug className="h-3.5 w-3.5" />
              View Integrations
            </Button>
          </Link>
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="rounded-lg border border-line bg-panel p-5">
            <h2 className="mb-3 text-sm font-semibold text-ink">Recorded Live Module Counts</h2>
            <div className="h-[240px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={[
                    { name: "IP", count: live!.counts.ip_analyses },
                    { name: "Email", count: live!.counts.email_analyses },
                    { name: "URL", count: live!.counts.url_analyses },
                    { name: "SMS", count: live!.counts.sms_events },
                    { name: "Caller", count: live!.counts.caller_reports },
                    { name: "Incidents", count: live!.counts.incidents_total },
                  ]}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a3c" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: "#93a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fill: "#64758b", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "#141f31", border: "1px solid #2c3c54", borderRadius: 8, fontSize: 11 }} />
                  <Bar dataKey="count" name="Live Records" fill="#10b981" radius={[4, 4, 0, 0]} barSize={32} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-lg border border-line bg-panel p-5">
            <h2 className="mb-3 text-sm font-semibold text-ink">Live Incidents by Severity</h2>
            <div className="h-[240px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={[
                    { name: "Critical", count: live!.incidents_by_severity.CRITICAL, color: "#ef4444" },
                    { name: "High", count: live!.incidents_by_severity.HIGH, color: "#f97316" },
                    { name: "Medium", count: live!.incidents_by_severity.MEDIUM, color: "#f59e0b" },
                    { name: "Low", count: live!.incidents_by_severity.LOW, color: "#10b981" },
                  ]}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a3c" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: "#93a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fill: "#64758b", fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "#141f31", border: "1px solid #2c3c54", borderRadius: 8, fontSize: 11 }} />
                  <Bar dataKey="count" name="Incidents" radius={[4, 4, 0, 0]} barSize={32}>
                    <Cell fill="#ef4444" />
                    <Cell fill="#f97316" />
                    <Cell fill="#f59e0b" />
                    <Cell fill="#10b981" />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
