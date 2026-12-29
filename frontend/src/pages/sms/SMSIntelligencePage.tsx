import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, MessageSquareWarning, ShieldCheck } from "lucide-react";
import { buildAuthHeaders } from "../../services/authApi";
import { useDataMode } from "../../context/DataModeContext";
import { DemoIntelBrowser } from "../../components/threats/DemoIntelBrowser";
import { DEMO_SMS_RECORDS, type DemoSmsRecord } from "../../data/demoEnvironment";
import { PageHeader } from "../../components/ui/Card";
import { Badge } from "../../components/ui/Badge";
import { DemoNotice } from "../../components/ui/DemoNotice";
import { cn } from "../../lib/utils";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? import.meta.env.VITE_API_URL ?? "/api/v1";

interface SMSEventItem {
  id: number;
  sender_id: string;
  message_preview: string;
  authorized_content_scan: boolean;
  risk_score: number;
  risk_level: string;
  phishing_patterns: string[];
  suspicious_urls: string[];
  explanation: string;
  provider: string;
  data_state: string;
  created_at: string | null;
}

export function SMSIntelligencePage() {
  const { isDemo } = useDataMode();
  const [view, setView] = useState<"records" | "analyzer">("records");
  const [senderId, setSenderId] = useState("");
  const [messageText, setMessageText] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [events, setEvents] = useState<SMSEventItem[]>([]);
  const [result, setResult] = useState<SMSEventItem | null>(null);
  const [error, setError] = useState("");

  const loadEvents = async () => {
    try {
      const res = await fetch(`${API_BASE}/sms/events?data_state=LIVE,HISTORICAL`, {
        credentials: "include",
        headers: buildAuthHeaders(),
      });
      if (res.ok) {
        const data = await res.json();
        setEvents(data.events || []);
      }
    } catch {
      /* leave events empty honestly */
    }
  };

  useEffect(() => {
    if (!isDemo) {
      loadEvents();
    }
  }, [isDemo]);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!senderId.trim()) return;
    setError("");
    setSubmitting(true);
    try {
      const res = await fetch(`${API_BASE}/sms/analyze`, {
        method: "POST",
        credentials: "include",
        headers: buildAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          sender_id: senderId.trim(),
          message_text: messageText,
          authorized_content_scan: authorized,
          data_state: isDemo ? "DEMO" : "LIVE",
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setResult(data);
        if (!isDemo) loadEvents();
      } else {
        setError("SMS analysis service returned an error.");
      }
    } catch {
      setError("SMS analysis service is currently unreachable.");
    } finally {
      setSubmitting(false);
    }
  };

  const inspectDemoSms = (rec: DemoSmsRecord) => {
    setSenderId(rec.sender);
    setMessageText(rec.message_content);
    setAuthorized(true);
    setResult(null);
    setView("analyzer");
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Intelligence · SMS"
        title="SMS Intelligence"
        subtitle="Authorized SMS phishing (smishing) analysis, URL extraction, and carrier webhook ingestion."
        meta={
          <>
            <Badge tone={isDemo ? "warn" : "ok"} dot>
              {isDemo ? "Demo dataset · synthetic" : "Live mode"}
            </Badge>
            {isDemo && <DemoNotice compact />}
          </>
        }
        actions={
          isDemo ? (
            <div className="inline-flex rounded-md border border-line bg-canvas p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setView("records")}
                className={cn(
                  "cursor-pointer rounded px-2.5 py-1 font-medium transition",
                  view === "records" ? "bg-panel text-ink" : "text-muted hover:text-ink",
                )}
              >
                Demo Records
              </button>
              <button
                type="button"
                onClick={() => setView("analyzer")}
                className={cn(
                  "cursor-pointer rounded px-2.5 py-1 font-medium transition",
                  view === "analyzer" ? "bg-panel text-ink" : "text-muted hover:text-ink",
                )}
              >
                SMS Analyzer
              </button>
            </div>
          ) : undefined
        }
      />

      {isDemo && view === "records" ? (
        <DemoIntelBrowser<DemoSmsRecord>
          datasetLabel="SMS Threat Samples (Demo Dataset)"
          rows={DEMO_SMS_RECORDS}
          searchPlaceholder="Search sender, message text, pattern, or classification..."
          searchText={(r) => `${r.id} ${r.sender} ${r.message_content} ${r.classification} ${r.detected_patterns.join(" ")}`}
          severityOf={(r) => r.risk_level}
          categoryLabel="classifications"
          categoryOf={(r) => r.classification}
          linkedIncidentOf={(r) => r.linked_incident_id}
          onInspectInAnalyzer={inspectDemoSms}
          inspectLabel="Open in SMS analyzer"
          metrics={[
            { label: "Total SMS samples", value: DEMO_SMS_RECORDS.length, hint: "Authorized demo dataset" },
            { label: "Smishing / Financial", value: DEMO_SMS_RECORDS.filter((r) => r.classification === "Smishing" || r.classification === "Financial Scam").length, tone: "crit", hint: "Urgent scam lures" },
            { label: "Critical / High risk", value: DEMO_SMS_RECORDS.filter((r) => r.risk_level === "CRITICAL" || r.risk_level === "HIGH").length, tone: "warn", hint: "Action recommended" },
            { label: "Linked to incidents", value: DEMO_SMS_RECORDS.filter((r) => r.linked_incident_id).length, tone: "cyan", hint: "Correlated campaigns" },
          ]}
          columns={[
            {
              key: "sender",
              label: "Sender",
              sortValue: (r) => r.sender,
              render: (r) => <span className="font-mono text-xs font-medium text-ink">{r.sender}</span>,
            },
            {
              key: "message",
              label: "Message Content",
              render: (r) => (
                <p className="max-w-[300px] truncate text-xs text-muted" title={r.message_content}>
                  {r.message_content}
                </p>
              ),
            },
            {
              key: "classification",
              label: "Classification",
              sortValue: (r) => r.classification,
              render: (r) => <span className="text-xs text-ink">{r.classification}</span>,
            },
            {
              key: "score",
              label: "Risk",
              align: "right",
              sortValue: (r) => r.risk_score,
              render: (r) => (
                <span className={cn("tnum font-mono text-xs font-semibold", r.risk_score >= 80 ? "text-crit" : r.risk_score >= 55 ? "text-warn" : "text-ok")}>
                  {r.risk_score}%
                </span>
              ),
            },
          ]}
          renderDetail={(r) => (
            <>
              <div className="rounded-md border border-line bg-canvas/70 px-3 py-2.5">
                <p className="text-[10px] uppercase tracking-wider text-faint">Sender</p>
                <p className="mt-0.5 font-mono text-sm font-semibold text-ink">{r.sender}</p>
              </div>
              <div className="rounded-md border border-line bg-canvas/50 px-3 py-2.5">
                <p className="text-[10px] uppercase tracking-wider text-faint">Message text</p>
                <p className="mt-1 leading-relaxed text-ink">{r.message_content}</p>
              </div>
              {r.detected_patterns.length > 0 ? (
                <div>
                  <p className="text-[10px] uppercase tracking-wider text-faint">Detected patterns</p>
                  <ul className="mt-1 space-y-1">
                    {r.detected_patterns.map((p) => (
                      <li key={p} className="rounded border border-line/70 bg-canvas/40 px-2.5 py-1.5 text-[11px] text-muted">
                        • {p}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p className="text-[11px] text-ok">No phishing or urgency patterns detected.</p>
              )}
            </>
          )}
        />
      ) : (
        <div className="space-y-4">
          <div className="rounded-lg border border-warn/30 bg-warn/10 px-4 py-2.5 text-xs text-warn">
            <strong>Privacy & Carrier Boundary:</strong> CyberKill only inspects SMS content when explicitly authorized or received via a connected provider webhook (<code className="font-mono text-cyan">/api/v1/sms/webhook/twilio</code>).
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <form onSubmit={handleAnalyze} className="space-y-4 rounded-lg border border-line bg-panel p-5">
              <div className="flex items-center gap-2">
                <MessageSquareWarning className="h-4 w-4 text-cyan" />
                <h2 className="text-sm font-semibold text-ink">Analyze Suspicious SMS</h2>
              </div>
              <div>
                <label className="block text-xs text-muted">Sender ID / Phone Number</label>
                <input
                  value={senderId}
                  onChange={(e) => setSenderId(e.target.value)}
                  placeholder="e.g. +14155550199 or BANK-ALERT"
                  className="mt-1 w-full rounded-md border border-line bg-canvas px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
                  required
                />
              </div>
              <div>
                <label className="block text-xs text-muted">Message Text</label>
                <textarea
                  value={messageText}
                  onChange={(e) => setMessageText(e.target.value)}
                  rows={4}
                  placeholder="Paste suspicious SMS content..."
                  className="mt-1 w-full rounded-md border border-line bg-canvas px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
                />
              </div>
              <label className="flex items-start gap-2 text-xs text-muted">
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                  className="mt-0.5 accent-[var(--color-brand)]"
                />
                <span>I explicitly authorize CyberKill to scan this SMS message text for phishing patterns and malicious URLs.</span>
              </label>
              <button
                type="submit"
                disabled={submitting}
                className="cursor-pointer rounded-md bg-cyan px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan/90 disabled:opacity-50"
              >
                {submitting ? "Analyzing..." : "Run SMS Threat Analysis"}
              </button>

              {error && <p className="text-xs text-crit">{error}</p>}

              {result && (
                <div className="rounded-md border border-line bg-canvas p-3 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-ink">Risk Classification: {result.risk_level}</span>
                    <span className="font-mono text-cyan">{(result.risk_score * 100).toFixed(0)}%</span>
                  </div>
                  <p className="mt-1 text-muted">{result.explanation}</p>
                </div>
              )}
            </form>

            <div className="rounded-lg border border-line bg-panel p-5">
              <h2 className="mb-3 text-sm font-semibold text-ink">
                {isDemo ? "Session Submissions" : "Live SMS Activity"}
              </h2>
              {events.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-12 text-center">
                  <ShieldCheck className="h-8 w-8 text-faint" />
                  <p className="mt-2 text-xs font-medium text-ink">
                    {isDemo ? "Submit a message to test the analyzer" : "No live SMS events recorded yet"}
                  </p>
                  <p className="mt-1 max-w-xs text-[11px] text-muted">
                    {isDemo
                      ? "Switch back to Demo Records to explore the synthetic smishing samples."
                      : "Connect a carrier webhook or submit an authorized scan to populate live SMS telemetry."}
                  </p>
                </div>
              ) : (
                <div className="max-h-[360px] space-y-2.5 overflow-y-auto">
                  {events.map((ev) => (
                    <div key={ev.id} className="rounded-md border border-line bg-canvas p-3 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-ink">{ev.sender_id}</span>
                        <span className="inline-flex items-center gap-1 text-[11px] font-medium text-warn">
                          {ev.risk_level === "LOW" ? (
                            <CheckCircle2 className="h-3 w-3 text-ok" />
                          ) : (
                            <AlertTriangle className="h-3 w-3" />
                          )}
                          {ev.risk_level} ({(ev.risk_score * 100).toFixed(0)}%)
                        </span>
                      </div>
                      <p className="mt-1 text-muted">{ev.explanation}</p>
                      <p className="mt-1 text-[10px] text-faint">
                        Provider: {ev.provider} · {ev.created_at ? new Date(ev.created_at).toLocaleString() : ""}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
