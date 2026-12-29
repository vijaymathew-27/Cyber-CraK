import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  BadgeCheck,
  CircleAlert,
  Flag,
  History,
  Info,
  MapPin,
  PhoneCall,
  PhoneOff,
  Search,
  ShieldAlert,
  Users,
} from "lucide-react";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Button } from "../../components/ui/Button";
import { Badge, RiskBadge, StatusBadge } from "../../components/ui/Badge";
import { Field, Input, Select, Textarea } from "../../components/ui/Field";
import { Modal } from "../../components/ui/Overlay";
import { DemoNotice } from "../../components/ui/DemoNotice";
import { ScoreGauge } from "../../components/ui/ScoreGauge";
import { ProgressBar } from "../../components/ui/Feedback";
import { useToast } from "../../components/ui/Toast";
import { useDataMode } from "../../context/DataModeContext";
import { DemoIntelBrowser } from "../../components/threats/DemoIntelBrowser";
import { DEMO_CALLER_RECORDS, type DemoCallerRecord } from "../../data/demoEnvironment";
import { api, type CallerResult } from "../../services/intelligenceApi";
import { demoCallerResult } from "../../services/demoResults";
import { incidents } from "../../data/demo";
import { cn, formatDateTime } from "../../lib/utils";

const countries = [
  { code: "+91", label: "India (+91)" },
  { code: "+1", label: "United States (+1)" },
  { code: "+44", label: "United Kingdom (+44)" },
  { code: "+971", label: "UAE (+971)" },
  { code: "+65", label: "Singapore (+65)" },
];

const communityReports = [
  { id: "CR-4410", category: "KYC impersonation", detail: "Caller claimed to be from bank KYC department and asked to install a screen-share app.", time: "2026-12-04T08:41:00Z", reporter: "Verified customer" },
  { id: "CR-4392", category: "Payment fraud", detail: "Instructed a victim to transfer funds to a 'safe account' during the call.", time: "2026-12-03T17:05:00Z", reporter: "Verified customer" },
  { id: "CR-4361", category: "Remote access", detail: "Requested AnyDesk installation to 'verify the account'.", time: "2026-12-03T11:22:00Z", reporter: "Community" },
  { id: "CR-4308", category: "Impersonation", detail: "Used a spoofed caller ID resembling the bank helpline.", time: "2026-12-02T15:48:00Z", reporter: "Verified customer" },
];

const recentLookups = [
  { number: "+91 98765 43210", risk: 0.94, time: "09:12", category: "KYC impersonation" },
  { number: "+91 90000 12345", risk: 0.81, time: "08:31", category: "Remote access" },
  { number: "+91 88001 22334", risk: 0.62, time: "04:36", category: "Loan scam" },
  { number: "+91 99887 66554", risk: 0.12, time: "Yesterday", category: "Unclassified" },
];

export function CallerIntelligencePage() {
  const toast = useToast();
  const { isDemo } = useDataMode();
  const [view, setView] = useState<"records" | "analyzer">("records");
  const [country, setCountry] = useState("+91");
  const [number, setNumber] = useState("9876543210");
  const [activeCall, setActiveCall] = useState(true);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<CallerResult | null>(() => (isDemo ? demoCallerResult("+919876543210", true) : null));
  const [source, setSource] = useState<"live" | "demo">(isDemo ? "demo" : "live");
  const [reportOpen, setReportOpen] = useState(false);
  const [reportCategory, setReportCategory] = useState("KYC impersonation");
  const [reportDetail, setReportDetail] = useState("");
  const [reportSubmitting, setReportSubmitting] = useState(false);

  const linkedIncidents = useMemo(
    () => incidents.filter((i) => i.phone && i.phone.replace(/\s/g, "").includes(number.replace(/\s/g, "").slice(-6))),
    [number],
  );

  const lookup = async () => {
    const digits = number.replace(/[^\d]/g, "");
    if (digits.length < 7) {
      setError("Enter a valid phone number with 7–15 digits.");
      return;
    }
    setError("");
    setLoading(true);
    const full = `${country}${digits}`;
    try {
      const res = await api.callerLookup(full, activeCall);
      setResult(res);
      setSource("live");
      toast.success("Caller reputation retrieved", `${res.phone_number} · ${res.risk_level}`);
    } catch {
      if (isDemo) {
        const demo = demoCallerResult(full, activeCall);
        setResult(demo);
        setSource("demo");
        toast.warning("Demo reputation shown", "Synthetic result generated in Demo Mode.");
      } else {
        setResult(null);
        toast.error("Caller reputation provider unavailable", "Live mode never falls back to synthetic caller data.");
      }
    } finally {
      setLoading(false);
    }
  };

  const inspectDemoCaller = (rec: DemoCallerRecord) => {
    const digits = rec.caller_number.replace(/[^\d]/g, "");
    setNumber(digits || "9876543210");
    setResult({
      ...demoCallerResult(rec.caller_number, false),
      phone_number: rec.caller_number,
      risk_score: rec.risk_score / 100,
      risk_level: rec.risk_level,
      report_count: rec.report_count,
      category: rec.reputation_status,
      reasons: [rec.risk_assessment],
    });
    setSource("demo");
    setView("analyzer");
  };

  const quickLookup = (value: string, call: boolean) => {
    setNumber(value.replace(/\D/g, "").slice(-10));
    setCountry("+91");
    setActiveCall(call);
    const full = `+91${value.replace(/\D/g, "").slice(-10)}`;
    setResult(demoCallerResult(full, call));
    setSource("demo");
  };

  const submitReport = async () => {
    if (!result) return;
    if (reportDetail.trim().length < 8) {
      toast.error("Report description too short", "Provide at least a short description of the suspicious behaviour.");
      return;
    }
    setReportSubmitting(true);
    try {
      await api.callerReport(result.phone_number, reportCategory, reportDetail);
      toast.success("Community report submitted", "Report persisted to the caller registry.");
      setResult((r) => (r ? { ...r, report_count: r.report_count + 1, risk_score: Math.min(1, r.risk_score + 0.04) } : r));
    } catch {
      if (isDemo) {
        toast.success("Report recorded (demo mode)", "Stored locally for this demo session.");
        setResult((r) => (r ? { ...r, report_count: r.report_count + 1 } : r));
      } else {
        toast.error("Could not submit report", "Live caller registry is unreachable.");
      }
    } finally {
      setReportSubmitting(false);
      setReportOpen(false);
      setReportDetail("");
    }
  };

  const activeResult = isDemo ? result : source === "live" ? result : null;
  const riskTone = activeResult ? (activeResult.risk_score >= 0.75 ? "crit" : activeResult.risk_score >= 0.5 ? "warn" : "ok") : "ok";

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Intelligence · Caller"
        title="Caller Intelligence"
        subtitle="Assess phone-number reputation, community reports and caller-related fraud indicators before a payment completes."
        meta={
          <>
            <Badge tone={isDemo ? "warn" : source === "live" ? "ok" : "muted"} dot>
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
                Caller Lookup
              </button>
            </div>
          ) : undefined
        }
      />

      {isDemo && view === "records" ? (
        <DemoIntelBrowser<DemoCallerRecord>
          datasetLabel="Caller Reputation Records (Demo Dataset)"
          rows={DEMO_CALLER_RECORDS}
          searchPlaceholder="Search caller number, carrier, country, or status..."
          searchText={(r) => `${r.id} ${r.caller_number} ${r.carrier} ${r.region} ${r.country} ${r.reputation_status} ${r.risk_assessment}`}
          severityOf={(r) => r.risk_level}
          categoryLabel="statuses"
          categoryOf={(r) => r.reputation_status}
          linkedIncidentOf={(r) => r.linked_incident_id}
          onInspectInAnalyzer={inspectDemoCaller}
          inspectLabel="Open in caller lookup"
          metrics={[
            { label: "Total callers reviewed", value: DEMO_CALLER_RECORDS.length, hint: "Masked synthetic numbers" },
            { label: "Scam / Impersonation", value: DEMO_CALLER_RECORDS.filter((r) => r.reputation_status === "Reported Scam" || r.reputation_status === "Impersonation").length, tone: "crit", hint: "High user report count" },
            { label: "Total reports", value: DEMO_CALLER_RECORDS.reduce((acc, r) => acc + r.report_count, 0), tone: "warn", hint: "Synthetic community reports" },
            { label: "Linked to incidents", value: DEMO_CALLER_RECORDS.filter((r) => r.linked_incident_id).length, tone: "cyan", hint: "Correlated voice threats" },
          ]}
          columns={[
            {
              key: "caller",
              label: "Caller Number",
              sortValue: (r) => r.caller_number,
              render: (r) => (
                <div>
                  <p className="font-mono text-xs font-medium text-ink">{r.caller_number}</p>
                  <p className="text-[10.5px] text-faint">{r.carrier}</p>
                </div>
              ),
            },
            {
              key: "region",
              label: "Region",
              sortValue: (r) => r.country,
              render: (r) => (
                <div>
                  <p className="text-xs text-ink">{r.country}</p>
                  <p className="text-[10.5px] text-faint">{r.region}</p>
                </div>
              ),
            },
            {
              key: "status",
              label: "Reputation",
              sortValue: (r) => r.reputation_status,
              render: (r) => <span className="text-xs text-ink">{r.reputation_status}</span>,
            },
            {
              key: "reports",
              label: "Reports",
              align: "right",
              sortValue: (r) => r.report_count,
              render: (r) => <span className="tnum font-mono text-xs text-muted">{r.report_count}</span>,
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
                <p className="text-[10px] uppercase tracking-wider text-faint">Caller Number</p>
                <p className="mt-0.5 font-mono text-sm font-semibold text-ink">{r.caller_number}</p>
                <p className="mt-0.5 text-[11px] text-muted">{r.carrier} · {r.region}, {r.country}</p>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded-md border border-line bg-canvas/50 px-3 py-2">
                  <p className="text-[10px] text-faint">Risk score</p>
                  <p className="tnum mt-0.5 font-mono text-sm font-semibold text-ink">{r.risk_score}/100</p>
                </div>
                <div className="rounded-md border border-line bg-canvas/50 px-3 py-2">
                  <p className="text-[10px] text-faint">Community reports</p>
                  <p className="tnum mt-0.5 font-mono text-sm font-semibold text-ink">{r.report_count}</p>
                </div>
              </div>
              <div>
                <p className="text-[10px] uppercase tracking-wider text-faint">Risk assessment</p>
                <p className="mt-1 leading-relaxed text-muted">{r.risk_assessment}</p>
              </div>
            </>
          )}
        />
      ) : (
      <>

      <div className="flex items-start gap-2.5 rounded-lg border border-line bg-panel px-4 py-3">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan" />
        <p className="text-[11px] leading-relaxed text-muted">
          <span className="font-medium text-ink">Important:</span> Caller reputation and approximate number-region
          information do not establish a person&apos;s real-time location or identity. Treat reputation signals as
          supporting evidence, never as proof of fraud.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-4">
          <SectionCard title="Caller lookup" subtitle="Number reputation & risk assessment" icon={<PhoneCall className="h-3.5 w-3.5" />}>
            <div className="space-y-3.5">
              <div className="grid grid-cols-[120px_1fr] gap-2">
                <Field label="Country code" htmlFor="country-code">
                  <Select id="country-code" value={country} onChange={(e) => setCountry(e.target.value)}>
                    {countries.map((c) => (
                      <option key={c.code} value={c.code}>{c.label}</option>
                    ))}
                  </Select>
                </Field>
                <Field label="Phone number" htmlFor="phone-number" error={error} required>
                  <Input
                    id="phone-number"
                    value={number}
                    onChange={(e) => setNumber(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && lookup()}
                    placeholder="98765 43210"
                    inputMode="tel"
                    autoComplete="tel"
                  />
                </Field>
              </div>

              <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
                <input
                  type="checkbox"
                  checked={activeCall}
                  onChange={(e) => setActiveCall(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 accent-[var(--color-brand)]"
                />
                <span>
                  <span className="block text-[11px] font-medium text-ink">Active call during payment</span>
                  <span className="block text-[10px] text-faint">Correlate with an in-progress payment session</span>
                </span>
              </label>

              <Button variant="primary" className="w-full" onClick={lookup} loading={loading}>
                <Search className="h-3.5 w-3.5" /> Analyse caller
              </Button>

              {isDemo && (
              <div>
                <p className="mb-1.5 text-[10px] font-medium tracking-wide text-faint uppercase">Sample numbers (demo)</p>
                <div className="flex flex-wrap gap-1.5">
                  {[
                    { label: "+91 98765 43210", value: "9876543210", call: true },
                    { label: "+91 90000 12345", value: "9000012345", call: true },
                    { label: "+91 88001 22334", value: "8800122334", call: false },
                  ].map((s) => (
                    <button
                      key={s.value}
                      onClick={() => quickLookup(s.value, s.call)}
                      className="cursor-pointer rounded-md border border-line bg-canvas/60 px-2 py-1 font-mono text-[10px] text-muted transition hover:border-cyan/40 hover:text-cyan"
                    >
                      {s.label}
                    </button>
                  ))}
                </div>
              </div>
              )}
            </div>
          </SectionCard>

          <SectionCard title="Recent lookups" subtitle="Session history" icon={<History className="h-3.5 w-3.5" />} bodyClassName="p-2">
            {isDemo ? (
            <ul className="space-y-0.5">
              {recentLookups.map((r) => (
                <li key={r.number}>
                  <button
                    onClick={() => {
                      setNumber(r.number.replace(/\D/g, "").slice(-10));
                      setActiveCall(false);
                      setResult(demoCallerResult(r.number.replace(/\s/g, ""), false));
                      setSource("demo");
                    }}
                    className="flex w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-left transition hover:bg-ink/[0.03]"
                  >
                    <span className="grid h-7 w-7 shrink-0 place-items-center rounded-md border border-line bg-raised">
                      <PhoneCall className="h-3 w-3 text-faint" />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block font-mono text-[10.5px] text-ink">{r.number}</span>
                      <span className="block truncate text-[9.5px] text-faint">{r.category} · {r.time}</span>
                    </span>
                    <span className={cn("tnum text-[10px] font-semibold", r.risk >= 0.75 ? "text-crit" : r.risk >= 0.5 ? "text-warn" : "text-ok")}>
                      {r.risk.toFixed(2)}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            ) : (
              <p className="px-3 py-6 text-center text-[11px] text-muted">No live caller lookups in this session yet.</p>
            )}
          </SectionCard>
        </div>

        <div className="space-y-4 xl:col-span-8">
          {!activeResult ? (
            <SectionCard title="Caller report" subtitle="Awaiting live lookup" icon={<PhoneCall className="h-3.5 w-3.5" />}>
              <div className="py-12 text-center">
                <PhoneCall className="mx-auto h-7 w-7 text-faint" />
                <p className="mt-2 text-xs font-medium text-ink">No live caller lookup yet</p>
                <p className="mt-1 text-[11px] text-muted">
                  Enter a phone number to query the connected caller reputation provider.
                </p>
              </div>
            </SectionCard>
          ) : (
            <>
              {activeResult.warning_message && (
                <div className="flex items-start gap-2.5 rounded-lg border border-crit/30 bg-crit/[0.08] px-4 py-3">
                  <CircleAlert className="mt-0.5 h-4 w-4 shrink-0 text-crit" />
                  <div>
                    <p className="text-xs font-semibold text-crit">Active-call payment warning</p>
                    <p className="mt-0.5 text-[11px] leading-relaxed text-muted">{activeResult.warning_message}</p>
                  </div>
                </div>
              )}

              <SectionCard
                title="Caller report"
                subtitle={`${activeResult.phone_number} · ${activeResult.provider}`}
                icon={<BadgeCheck className="h-3.5 w-3.5" />}
                action={
                  <div className="flex items-center gap-2">
                    <Badge tone={source === "live" ? "ok" : "warn"}>{source === "live" ? "LIVE" : "DEMO"}</Badge>
                    <Button size="sm" variant="secondary" onClick={() => setReportOpen(true)}>
                      <Flag className="h-3 w-3" /> Report
                    </Button>
                  </div>
                }
              >
                <div className="grid grid-cols-1 gap-5 md:grid-cols-[auto_1fr]">
                  <div className="flex flex-col items-center border-b border-line/60 pb-4 md:border-r md:border-b-0 md:pr-6 md:pb-0">
                    <ScoreGauge score={activeResult.risk_score} label="Reputation risk" size={168} />
                    <div className="mt-3 flex flex-col items-center gap-1">
                      <RiskBadge score={activeResult.risk_score} />
                      <p className="text-[10px] text-faint">{activeResult.report_count} community reports</p>
                    </div>
                  </div>

                  <div className="space-y-3">
                    <div className="grid grid-cols-2 gap-2">
                      <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2">
                        <p className="text-[9.5px] tracking-wide text-faint uppercase">Caller identity</p>
                        <p className="mt-0.5 truncate text-xs font-medium text-ink">{activeResult.caller_name ?? "Not available"}</p>
                      </div>
                      <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2">
                        <p className="text-[9.5px] tracking-wide text-faint uppercase">Category</p>
                        <p className="mt-0.5 truncate text-xs font-medium text-ink">{activeResult.category.replace(/_/g, " ")}</p>
                      </div>
                      <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2">
                        <p className="text-[9.5px] tracking-wide text-faint uppercase">Number validity</p>
                        <p className={cn("mt-0.5 text-xs font-medium", activeResult.is_valid ? "text-ok" : "text-crit")}>
                          {activeResult.is_valid ? "Valid format" : "Invalid format"}
                        </p>
                      </div>
                      <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2">
                        <p className="text-[9.5px] tracking-wide text-faint uppercase">Region</p>
                        <p className="mt-0.5 flex items-center gap-1 text-xs font-medium text-ink">
                          <MapPin className="h-3 w-3 text-faint" /> Approx. number region
                        </p>
                      </div>
                    </div>

                    <div>
                      <div className="mb-1 flex items-center justify-between text-[10px]">
                        <span className="text-muted">Spam reputation</span>
                        <span className="tnum text-faint">{Math.round((1 - activeResult.risk_score) * 100)}% trusted</span>
                      </div>
                      <ProgressBar value={1 - activeResult.risk_score} tone={riskTone === "crit" ? "crit" : riskTone === "warn" ? "warn" : "ok"} />
                    </div>

                    <div>
                      <p className="mb-1.5 text-[10px] font-semibold tracking-wide text-faint uppercase">Reputation signals</p>
                      <ul className="space-y-1.5">
                        {activeResult.reasons.map((r, i) => (
                          <li key={i} className="flex items-start gap-2 text-[11px] leading-relaxed text-muted">
                            <ShieldAlert className="mt-0.5 h-3 w-3 shrink-0 text-warn" /> {r}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              </SectionCard>
            </>
          )}

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <SectionCard
              title="Associated threat incidents"
              subtitle="Correlated by caller number"
              icon={<ShieldAlert className="h-3.5 w-3.5" />}
              bodyClassName="p-2"
            >
              {isDemo && linkedIncidents.length > 0 ? (
                <ul className="space-y-0.5">
                  {linkedIncidents.map((inc) => (
                    <li key={inc.id}>
                      <Link
                        to={`/investigations?incident=${inc.id}`}
                        className="flex items-center gap-2 rounded-lg px-2.5 py-2 transition hover:bg-ink/[0.03]"
                      >
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[11px] text-ink">{inc.title}</span>
                          <span className="block text-[9.5px] text-faint">{inc.id} · {inc.category}</span>
                        </span>
                        <StatusBadge status={inc.status} />
                      </Link>
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="px-3 py-8 text-center">
                  <PhoneOff className="mx-auto h-5 w-5 text-faint" />
                  <p className="mt-2 text-[11px] text-muted">
                    {isDemo ? "No linked incidents for this number in the demo dataset." : "No live correlated incidents for this caller yet."}
                  </p>
                </div>
              )}
            </SectionCard>

            <SectionCard
              title="Community reports"
              subtitle="User-submitted suspicious activity"
              icon={<Users className="h-3.5 w-3.5" />}
              bodyClassName="p-2"
            >
              {isDemo ? (
              <ul className="max-h-56 space-y-0.5 overflow-y-auto">
                {communityReports.map((r) => (
                  <li key={r.id} className="rounded-lg px-2.5 py-2 transition hover:bg-ink/[0.02]">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[11px] font-medium text-ink">{r.category}</p>
                      <span className="text-[9px] text-faint">{formatDateTime(r.time)}</span>
                    </div>
                    <p className="mt-0.5 text-[10px] leading-relaxed text-muted">{r.detail}</p>
                    <p className="mt-1 text-[9px] text-faint">Reported by {r.reporter} · {r.id}</p>
                  </li>
                ))}
              </ul>
              ) : (
                <p className="px-3 py-8 text-center text-[11px] text-muted">No verified community reports available in Live Mode yet.</p>
              )}
            </SectionCard>
          </div>
        </div>
      </div>

      <Modal
        open={reportOpen}
        onClose={() => setReportOpen(false)}
        title="Submit caller report"
        description={`Add community intelligence for ${activeResult?.phone_number ?? number}`}
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setReportOpen(false)}>Cancel</Button>
            <Button variant="primary" size="sm" onClick={submitReport} loading={reportSubmitting}>Submit report</Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label="Incident category" htmlFor="report-category" required>
            <Select id="report-category" value={reportCategory} onChange={(e) => setReportCategory(e.target.value)}>
              <option>KYC impersonation</option>
              <option>Payment fraud</option>
              <option>Remote access request</option>
              <option>Loan scam</option>
              <option>Other suspicious behaviour</option>
            </Select>
          </Field>
          <Field
            label="Description"
            htmlFor="report-detail"
            hint="Do not include OTPs, PINs, passwords or full card numbers."
            required
          >
            <Textarea
              id="report-detail"
              value={reportDetail}
              onChange={(e) => setReportDetail(e.target.value)}
              placeholder="Describe what the caller said or requested…"
            />
          </Field>
        </div>
      </Modal>
      </>
      )}
    </div>
  );
}
