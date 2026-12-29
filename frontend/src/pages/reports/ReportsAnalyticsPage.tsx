import { useEffect, useState } from "react";
import { Download, FileBarChart2, FilePlus2, RefreshCw } from "lucide-react";
import { useDataMode } from "../../context/DataModeContext";
import { authApi, type LiveReportsSummary } from "../../services/authApi";
import {
  DEMO_CALLER_RECORDS,
  DEMO_EMAIL_RECORDS,
  DEMO_ENDPOINTS,
  DEMO_INCIDENTS,
  DEMO_IP_RECORDS,
  DEMO_SMS_RECORDS,
  DEMO_SNAPSHOT_TIME,
} from "../../data/demoEnvironment";
import { InfoTip } from "../../components/ui/InfoTip";
import { Button } from "../../components/ui/Button";
import { useToast } from "../../components/ui/Toast";
import { useAuth } from "../../components/auth/AuthContext";

export function ReportsAnalyticsPage() {
  const { isDemo } = useDataMode();
  const { isReadOnly } = useAuth();
  const toast = useToast();
  const [summary, setSummary] = useState<LiveReportsSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [title, setTitle] = useState("CyberCraK Security Summary");

  const load = async () => {
    setLoading(true);
    try {
      const data = await authApi.liveReportsSummary();
      setSummary(data);
    } catch (err) {
      toast.error("Could not load live reports", err instanceof Error ? err.message : undefined);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!isDemo) load();
  }, [isDemo]);

  const handleGenerate = async () => {
    if (isDemo) {
      toast.info("Demo Mode", "Switch to Live Mode to persist a snapshot report on the server.");
      return;
    }
    setGenerating(true);
    try {
      await authApi.generateReport({
        title: title.trim() || "CyberCraK Security Summary",
        report_type: "LIVE_SUMMARY",
      });
      toast.success("Report generated", "Saved using actual live record counts.");
      await load();
    } catch (err) {
      toast.error("Report generation failed", err instanceof Error ? err.message : undefined);
    } finally {
      setGenerating(false);
    }
  };

  const statRows = isDemo
    ? [
        { label: "Security Incidents", value: DEMO_INCIDENTS.length },
        { label: "IP Analyses", value: DEMO_IP_RECORDS.length },
        { label: "Email Scans", value: DEMO_EMAIL_RECORDS.length },
        { label: "SMS Events", value: DEMO_SMS_RECORDS.length },
        { label: "Caller Reports", value: DEMO_CALLER_RECORDS.length },
        { label: "Monitored Endpoints", value: DEMO_ENDPOINTS.length },
      ]
    : summary
      ? [
          { label: "Security Incidents", value: summary.counts.incidents_total },
          { label: "IP Analyses", value: summary.counts.ip_analyses },
          { label: "Email Scans", value: summary.counts.email_analyses },
          { label: "SMS Events", value: summary.counts.sms_events },
          { label: "Caller Reports", value: summary.counts.caller_reports },
          { label: "Threat Events", value: summary.counts.threat_events },
        ]
      : [];

  const exportJson = () => {
    const payload = isDemo
      ? {
          environment: "DEMO_SYNTHETIC",
          generated_at: DEMO_SNAPSHOT_TIME,
          counts: Object.fromEntries(statRows.map((r) => [r.label, r.value])),
          incidents: DEMO_INCIDENTS.map((i) => ({ id: i.id, title: i.title, severity: i.severity, status: i.status })),
        }
      : summary;
    if (!payload) return;
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cybercrak-${isDemo ? "demo" : "live"}-report.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight text-ink">
            <FileBarChart2 className="h-5 w-5 text-cyan" />
            Reports
            <InfoTip text="Exports factual security summaries strictly from the currently selected data environment." />
          </h1>
          <p className="mt-1 text-xs text-muted">
            {isDemo
              ? "Synthetic report preview reflecting the coherent Demo Mode dataset."
              : "Factual summaries built only from verified Live Mode records."}
          </p>
        </div>

        <div className="flex items-center gap-2">
          {!isDemo && (
            <Button variant="ghost" size="sm" onClick={load} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          )}
          <Button variant="secondary" size="sm" onClick={exportJson} disabled={!isDemo && !summary}>
            <Download className="h-3.5 w-3.5" />
            Export JSON
          </Button>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {statRows.map((row) => (
          <div key={row.label} className="rounded-lg border border-line bg-panel p-4">
            <div className="text-xs text-muted">{row.label}</div>
            <div className="mt-2 text-2xl font-semibold text-ink tnum">{row.value}</div>
          </div>
        ))}
      </div>

      {!isDemo && summary?.data_state === "NO_DATA_AVAILABLE" && (
        <div className="rounded-lg border border-dashed border-line-strong bg-panel p-8 text-center">
          <p className="text-sm font-semibold text-ink">No live records available yet</p>
          <p className="mt-1 text-xs text-muted">
            Run checks in Live Mode or connect data sources to populate live reports.
          </p>
        </div>
      )}

      {!isReadOnly && (
        <div className="rounded-lg border border-line bg-panel p-5">
          <h2 className="text-sm font-semibold text-ink">Generate Snapshot Report</h2>
          <p className="mt-1 text-xs text-muted">
            {isDemo
              ? "Export the current synthetic summary using JSON above, or switch to Live Mode to save server reports."
              : "Saves a timestamped summary capturing the exact live counts above."}
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="min-w-[240px] flex-1 rounded-md border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
            />
            <Button variant="primary" size="sm" onClick={handleGenerate} disabled={generating}>
              <FilePlus2 className="h-3.5 w-3.5" />
              {generating ? "Generating…" : "Generate Report"}
            </Button>
          </div>
        </div>
      )}

      {!isDemo && summary && (
        <div className="rounded-lg border border-line bg-panel p-5">
          <h2 className="text-sm font-semibold text-ink">Saved Live Reports ({summary.reports.length})</h2>
          {summary.reports.length === 0 ? (
            <p className="mt-2 text-xs text-faint">No saved live reports yet.</p>
          ) : (
            <div className="mt-3 divide-y divide-line">
              {summary.reports.map((rep) => (
                <div key={rep.id} className="py-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">{rep.title}</span>
                    <span className="text-[10.5px] text-faint">{new Date(rep.created_at).toLocaleString()}</span>
                  </div>
                  <p className="mt-1 text-muted">{rep.summary}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
