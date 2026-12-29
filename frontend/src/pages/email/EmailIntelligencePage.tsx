import { useRef, useState } from "react";
import {
  AtSign,
  BadgeCheck,
  CircleAlert,
  CircleCheck,
  CircleX,
  FileText,
  Fingerprint,
  Link2,
  MailWarning,
  Paperclip,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Upload,
  XCircle,
} from "lucide-react";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { Field, Input, Textarea } from "../../components/ui/Field";
import { Segmented } from "../../components/ui/Tabs";
import { DemoNotice } from "../../components/ui/DemoNotice";
import { EmptyState } from "../../components/ui/Feedback";
import { ScoreGauge } from "../../components/ui/ScoreGauge";
import { useToast } from "../../components/ui/Toast";
import { useDataMode } from "../../context/DataModeContext";
import { DemoIntelBrowser } from "../../components/threats/DemoIntelBrowser";
import { DEMO_EMAIL_RECORDS, type DemoEmailRecord } from "../../data/demoEnvironment";
import { api, type EmailResult } from "../../services/intelligenceApi";
import { demoEmailResult } from "../../services/demoResults";
import { cn, formatDateTime } from "../../lib/utils";

type Mode = "paste" | "upload" | "sender";

const recentAnalyses = [
  { id: "EML-2041", subject: "URGENT: Account suspension notice", sender: "security@hdfcbank-alerts.net", classification: "HIGH_RISK_PHISHING", risk: 0.88, time: "2026-12-04T09:02:00Z" },
  { id: "EML-2038", subject: "Invoice INV-99301 overdue", sender: "billing@vendor-invoices.co", classification: "SUSPICIOUS", risk: 0.77, time: "2026-12-03T18:24:00Z" },
  { id: "EML-2031", subject: "Your monthly statement", sender: "statements@hdfcbank.com", classification: "BENIGN", risk: 0.06, time: "2026-12-03T14:12:00Z" },
];

function authTone(status: string) {
  const s = status.toUpperCase();
  if (s === "PASS") return "ok";
  if (s === "NONE" || s === "MISSING" || s === "FAIL" || s === "TEMPERROR" || s === "PERMERROR") return "crit";
  return "warn";
}

function AuthBadge({ label, status, explanation }: { label: string; status: string; explanation: string }) {
  const tone = authTone(status);
  const Icon = tone === "ok" ? CircleCheck : tone === "crit" ? CircleX : CircleAlert;
  return (
    <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] font-semibold tracking-wide text-faint uppercase">{label}</span>
        <span
          className={cn(
            "inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5 text-[9px] font-bold",
            tone === "ok" && "border-ok/30 bg-ok/10 text-ok",
            tone === "warn" && "border-warn/30 bg-warn/10 text-warn",
            tone === "crit" && "border-crit/30 bg-crit/10 text-crit",
          )}
        >
          <Icon className="h-2.5 w-2.5" /> {status}
        </span>
      </div>
      <p className="mt-1.5 text-[10px] leading-relaxed text-muted">{explanation}</p>
    </div>
  );
}

export function EmailIntelligencePage() {
  const toast = useToast();
  const { isDemo } = useDataMode();
  const [view, setView] = useState<"records" | "analyzer">("records");
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [mode, setMode] = useState<Mode>("paste");
  const [subject, setSubject] = useState("URGENT: Your account will be suspended in 24 hours");
  const [sender, setSender] = useState("HDFC Bank Security <security@hdfcbank-alerts.net>");
  const [replyTo, setReplyTo] = useState("recovery@secure-mailer.co");
  const [body, setBody] = useState(
    "Dear customer,\n\nYour account has been flagged for unusual activity. To prevent permanent suspension within 24 hours, verify your identity immediately at https://secure-verify-account.com/login and re-enter your net banking credentials.\n\nFailure to act will result in account closure.\n\nHDFC Bank Security Team",
  );
  const [fileText, setFileText] = useState("");
  const [fileName, setFileName] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [analysis, setAnalysis] = useState<EmailResult | null>(isDemo ? demoEmailResult : null);
  const [source, setSource] = useState<"live" | "demo" | null>(isDemo ? "demo" : null);

  const extractDomain = (value: string) => {
    const match = value.match(/@([\w.-]+)/);
    return match ? match[1].toLowerCase() : "";
  };

  const handleFile = (file: File | undefined) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".eml") && !file.name.toLowerCase().endsWith(".txt")) {
      toast.error("Unsupported file", "Upload a .eml or .txt email file.");
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      toast.error("File too large", "Email analysis supports files up to 2 MB.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      setFileText(String(reader.result ?? ""));
      setFileName(file.name);
      toast.success("Email loaded", `${file.name} is ready for analysis.`);
    };
    reader.onerror = () => toast.error("Could not read file", "Please try uploading the email again.");
    reader.readAsText(file);
  };

  const analyze = async () => {
    setError("");
    if (mode === "sender" && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(sender.trim())) {
      setError("Enter a valid sender email address (e.g. analyst@bank.com).");
      return;
    }
    if (mode === "paste" && body.trim().length < 20) {
      setError("Paste the email body (at least 20 characters) to analyse.");
      return;
    }
    if (mode === "upload" && !fileText) {
      setError("Upload a .eml file before running the analysis.");
      return;
    }
    setLoading(true);
    const payload =
      mode === "upload"
        ? { raw_eml: fileText }
        : {
            subject,
            sender,
            reply_to: replyTo,
            body,
          };
    try {
      const result = await api.emailAnalyze(payload);
      setAnalysis(result);
      setSource("live");
      toast.success("Email analysis complete", `${result.classification.replace(/_/g, " ")} · risk ${result.risk_score.toFixed(2)}`);
    } catch {
      if (isDemo) {
        const domain = extractDomain(sender);
        const demo: EmailResult = {
          ...demoEmailResult,
          subject: subject || demoEmailResult.subject,
          sender: sender || demoEmailResult.sender,
          sender_domain: domain || demoEmailResult.sender_domain,
        };
        setAnalysis(demo);
        setSource("demo");
        toast.warning("Demo report shown", "Synthetic result generated in Demo Mode.");
      } else {
        setAnalysis(null);
        setSource(null);
        toast.error("Email analysis engine unavailable", "Live mode never falls back to synthetic reports.");
      }
    } finally {
      setLoading(false);
    }
  };

  const inspectDemoEmail = (rec: DemoEmailRecord) => {
    setSubject(rec.subject);
    setSender(rec.sender);
    setReplyTo(rec.reply_to);
    setBody(rec.analysis_result);
    setAnalysis({
      ...demoEmailResult,
      subject: rec.subject,
      sender: rec.sender,
      reply_to: rec.reply_to,
      sender_domain: extractDomain(rec.sender),
      spf_status: rec.spf,
      dkim_status: rec.dkim,
      dmarc_status: rec.dmarc,
      risk_score: rec.risk_score / 100,
      classification: rec.classification.toUpperCase().replace(/\s+/g, "_"),
      content_risk_indicators: rec.suspicious_indicators,
      links: rec.linked_url ? [rec.linked_url] : [],
      suspicious_links: rec.linked_url && rec.risk_score >= 50 ? [rec.linked_url] : [],
    });
    setSource("demo");
    setView("analyzer");
  };

  const activeAnalysis = isDemo ? analysis : source === "live" ? analysis : null;
  const classificationTone =
    activeAnalysis?.classification.includes("HIGH") || activeAnalysis?.classification === "PHISHING" ? "crit" : activeAnalysis?.classification === "SUSPICIOUS" ? "warn" : "ok";

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Intelligence · Email"
        title="Email Intelligence"
        subtitle="Detect phishing, impersonation and social-engineering emails with explainable, non-technical evidence."
        meta={
          <>
            <Badge tone={isDemo ? "warn" : source === "live" ? "ok" : "muted"} dot>
              {isDemo ? "Demo dataset · synthetic" : "Live analyser"}
            </Badge>
            {isDemo && <DemoNotice compact />}
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {isDemo && (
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
                  Email Analyzer
                </button>
              </div>
            )}
            <Button variant="ghost" onClick={() => { setAnalysis(null); setSource(null); }} disabled={!activeAnalysis}>
              Clear results
            </Button>
          </div>
        }
      />

      {isDemo && view === "records" ? (
        <DemoIntelBrowser<DemoEmailRecord>
          datasetLabel="Analyzed Emails (Demo Dataset)"
          rows={DEMO_EMAIL_RECORDS}
          searchPlaceholder="Search sender, subject, classification, or indicator..."
          searchText={(r) => `${r.id} ${r.sender} ${r.reply_to} ${r.subject} ${r.classification} ${r.suspicious_indicators.join(" ")}`}
          severityOf={(r) => r.risk_level}
          categoryLabel="classifications"
          categoryOf={(r) => r.classification}
          linkedIncidentOf={(r) => r.linked_incident_id}
          onInspectInAnalyzer={inspectDemoEmail}
          inspectLabel="Open in email analyzer"
          metrics={[
            { label: "Emails analyzed", value: DEMO_EMAIL_RECORDS.length, hint: "Synthetic mailbox sample" },
            { label: "Phishing / Spoofed", value: DEMO_EMAIL_RECORDS.filter((r) => r.classification === "Phishing" || r.classification === "Spoofed Sender").length, tone: "crit", hint: "High impersonation risk" },
            { label: "DMARC failed / missing", value: DEMO_EMAIL_RECORDS.filter((r) => r.dmarc !== "PASS").length, tone: "warn", hint: "Authentication anomalies" },
            { label: "Linked to incidents", value: DEMO_EMAIL_RECORDS.filter((r) => r.linked_incident_id).length, tone: "cyan", hint: "Cross-channel evidence" },
          ]}
          columns={[
            {
              key: "subject",
              label: "Subject / Sender",
              sortValue: (r) => r.subject,
              render: (r) => (
                <div className="max-w-[260px]">
                  <p className="truncate text-xs font-medium text-ink">{r.subject}</p>
                  <p className="truncate font-mono text-[10.5px] text-faint">{r.sender}</p>
                </div>
              ),
            },
            {
              key: "classification",
              label: "Classification",
              sortValue: (r) => r.classification,
              render: (r) => <span className="text-xs text-ink">{r.classification}</span>,
            },
            {
              key: "auth",
              label: "SPF / DKIM / DMARC",
              render: (r) => (
                <span className="font-mono text-[10.5px] text-muted">
                  <span className={r.spf === "PASS" ? "text-ok" : "text-crit"}>{r.spf}</span>
                  {" · "}
                  <span className={r.dkim === "PASS" ? "text-ok" : "text-crit"}>{r.dkim}</span>
                  {" · "}
                  <span className={r.dmarc === "PASS" ? "text-ok" : "text-crit"}>{r.dmarc}</span>
                </span>
              ),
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
                <p className="text-xs font-semibold text-ink">{r.subject}</p>
                <p className="mt-1 font-mono text-[10.5px] text-muted">From: {r.sender}</p>
                <p className="font-mono text-[10.5px] text-faint">Reply-To: {r.reply_to}</p>
              </div>
              <div className="grid grid-cols-3 gap-2 text-center">
                {[{ k: "SPF", v: r.spf }, { k: "DKIM", v: r.dkim }, { k: "DMARC", v: r.dmarc }].map((a) => (
                  <div key={a.k} className="rounded-md border border-line bg-canvas/50 px-2 py-1.5">
                    <p className="text-[9.5px] text-faint">{a.k}</p>
                    <p className={cn("font-mono text-[11px] font-semibold", a.v === "PASS" ? "text-ok" : "text-crit")}>{a.v}</p>
                  </div>
                ))}
              </div>
              <div>
                <p className="text-[10px] uppercase tracking-wider text-faint">Analysis result</p>
                <p className="mt-1 leading-relaxed text-muted">{r.analysis_result}</p>
              </div>
              {r.suspicious_indicators.length > 0 && (
                <div>
                  <p className="text-[10px] uppercase tracking-wider text-faint">Suspicious indicators</p>
                  <ul className="mt-1 space-y-1">
                    {r.suspicious_indicators.map((ind) => (
                      <li key={ind} className="rounded border border-line/70 bg-canvas/40 px-2.5 py-1.5 text-[11px] text-muted">
                        • {ind}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {r.linked_url && (
                <div className="rounded-md border border-line bg-canvas/50 px-3 py-2">
                  <p className="text-[10px] text-faint">Extracted link (never opened)</p>
                  <p className="mt-0.5 break-all font-mono text-[10.5px] text-cyan">{r.linked_url}</p>
                </div>
              )}
            </>
          )}
        />
      ) : (

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-4">
          <SectionCard title="Analyse an email" subtitle="Paste, upload or check a sender" icon={<MailWarning className="h-3.5 w-3.5" />}>
            <Segmented
              value={mode}
              onChange={(v) => setMode(v as Mode)}
              items={[
                { id: "paste", label: "Paste" },
                { id: "upload", label: "Upload .eml" },
                { id: "sender", label: "Sender" },
              ]}
              className="mb-3.5 w-full"
            />

            {mode === "paste" && (
              <div className="space-y-3">
                <Field label="Subject" htmlFor="email-subject">
                  <Input id="email-subject" value={subject} onChange={(e) => setSubject(e.target.value)} placeholder="Email subject" />
                </Field>
                <Field label="Sender" htmlFor="email-sender" hint="Include display name where possible">
                  <Input id="email-sender" value={sender} onChange={(e) => setSender(e.target.value)} placeholder="Bank Security <security@bank.com>" />
                </Field>
                <Field label="Reply-To" htmlFor="email-reply">
                  <Input id="email-reply" value={replyTo} onChange={(e) => setReplyTo(e.target.value)} placeholder="reply@domain.com" />
                </Field>
                <Field label="Email body" htmlFor="email-body" error={error} required>
                  <Textarea id="email-body" value={body} onChange={(e) => setBody(e.target.value)} className="min-h-40" />
                </Field>
              </div>
            )}

            {mode === "upload" && (
              <div>
                <button
                  onClick={() => fileRef.current?.click()}
                  className="flex w-full cursor-pointer flex-col items-center rounded-xl border border-dashed border-line bg-canvas/40 px-4 py-8 text-center transition hover:border-cyan/40 hover:bg-cyan/[0.03]"
                >
                  <Upload className="h-6 w-6 text-faint" />
                  <p className="mt-2 text-xs font-medium text-ink">Upload email file</p>
                  <p className="mt-0.5 text-[10px] text-muted">.eml or .txt · up to 2 MB</p>
                  {fileName && (
                    <span className="mt-2 inline-flex items-center gap-1 rounded-full border border-ok/30 bg-ok/10 px-2 py-0.5 text-[10px] text-ok">
                      <FileText className="h-2.5 w-2.5" /> {fileName}
                    </span>
                  )}
                </button>
                <input
                  ref={fileRef}
                  type="file"
                  accept=".eml,.txt"
                  className="hidden"
                  onChange={(e) => handleFile(e.target.files?.[0])}
                />
                {fileText && (
                  <pre className="mt-3 max-h-32 overflow-y-auto rounded-lg border border-line bg-canvas/60 p-2.5 text-[9px] leading-relaxed whitespace-pre-wrap text-muted">
                    {fileText.slice(0, 700)}
                  </pre>
                )}
                {error && <p className="mt-2 text-[11px] text-crit" role="alert">{error}</p>}
              </div>
            )}

            {mode === "sender" && (
              <div className="space-y-3">
                <Field label="Sender address" htmlFor="sender-only" error={error} hint="Checks domain reputation and lookalike similarity" required>
                  <Input id="sender-only" value={sender} onChange={(e) => setSender(e.target.value)} placeholder="security@hdfcbank-alerts.net" />
                </Field>
              </div>
            )}

            <Button variant="primary" className="mt-4 w-full" onClick={analyze} loading={loading}>
              <ScanSearch className="h-3.5 w-3.5" /> Run email analysis
            </Button>

            <p className="mt-3 flex items-start gap-1.5 text-[10px] leading-relaxed text-faint">
              <ShieldCheck className="mt-0.5 h-3 w-3 shrink-0 text-cyan" />
              Links are inspected passively. CyberKill never opens potentially malicious links in your browser.
            </p>
          </SectionCard>

          <SectionCard title="Recent analyses" subtitle="Latest email reports" icon={<FileText className="h-3.5 w-3.5" />} bodyClassName="p-2">
            {isDemo ? (
            <ul className="space-y-0.5">
              {recentAnalyses.map((r) => (
                <li key={r.id} className="rounded-lg px-2.5 py-2 transition hover:bg-ink/[0.02]">
                  <div className="flex items-center justify-between gap-2">
                    <p className="truncate text-[11px] text-ink">{r.subject}</p>
                    <Badge tone={r.classification.includes("HIGH") ? "crit" : r.classification === "SUSPICIOUS" ? "warn" : "ok"}>
                      {r.risk.toFixed(2)}
                    </Badge>
                  </div>
                  <p className="mt-0.5 truncate font-mono text-[9.5px] text-faint">{r.sender}</p>
                  <p className="mt-0.5 text-[9px] text-faint">{formatDateTime(r.time)} · {r.classification.replace(/_/g, " ")}</p>
                </li>
              ))}
            </ul>
            ) : (
              <p className="px-3 py-6 text-center text-[11px] text-muted">No live email analyses recorded yet.</p>
            )}
          </SectionCard>
        </div>

        <div className="space-y-4 xl:col-span-8">
          {!activeAnalysis ? (
            <SectionCard title="Email analysis report" subtitle="Submit an email to generate a report" icon={<ShieldAlert className="h-3.5 w-3.5" />}>
              <EmptyState
                title="No email analysed yet"
                description="Paste an email, upload a .eml file or enter a sender address to begin the analysis."
                icon={<MailWarning className="h-5 w-5" />}
              />
            </SectionCard>
          ) : (
            <>
              <SectionCard
                title="Final analysis"
                subtitle={`${activeAnalysis.sender_domain ?? "unknown domain"} · ${activeAnalysis.classification.replace(/_/g, " ")}`}
                icon={<ShieldAlert className="h-3.5 w-3.5" />}
                action={<Badge tone={source === "live" ? "ok" : "warn"}>{source === "live" ? "LIVE" : "DEMO"}</Badge>}
              >
                <div className="grid grid-cols-1 gap-5 md:grid-cols-[auto_1fr]">
                  <div className="flex flex-col items-center border-b border-line/60 pb-4 md:border-r md:border-b-0 md:pr-6 md:pb-0">
                    <ScoreGauge score={activeAnalysis.risk_score} label="Threat score" size={168} />
                    <Badge tone={classificationTone} className="mt-3">{activeAnalysis.classification.replace(/_/g, " ")}</Badge>
                  </div>
                  <div className="space-y-3">
                    <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
                      <p className="text-[10px] font-semibold tracking-wide text-faint uppercase">Recommended action</p>
                      <p className="mt-1 text-[11px] leading-relaxed text-ink">
                        {activeAnalysis.risk_score >= 0.75
                          ? "Quarantine this email, block the sender domain at the gateway, and warn recipients. Do not click any links or open attachments."
                          : activeAnalysis.risk_score >= 0.4
                            ? "Treat with caution. Verify the sender through an independent channel before acting on the request."
                            : "No strong phishing indicators detected. Continue standard handling."}
                      </p>
                    </div>
                    <div>
                      <p className="mb-1.5 text-[10px] font-semibold tracking-wide text-faint uppercase">Key evidence</p>
                      <ul className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                        {[
                          activeAnalysis.lookalike_match.is_lookalike ? `Lookalike domain (${Math.round(activeAnalysis.lookalike_match.similarity * 100)}% similar to ${activeAnalysis.lookalike_match.matched_trusted})` : "No lookalike domain detected",
                          `SPF ${activeAnalysis.spf_status} · DKIM ${activeAnalysis.dkim_status} · DMARC ${activeAnalysis.dmarc_status}`,
                          `${activeAnalysis.suspicious_links.length} suspicious link(s) detected`,
                          `${activeAnalysis.content_risk_indicators.length} social-engineering indicator(s)`,
                        ].map((e) => (
                          <li key={e} className="flex items-start gap-1.5 text-[10.5px] leading-relaxed text-muted">
                            <ShieldAlert className="mt-0.5 h-3 w-3 shrink-0 text-warn" /> {e}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              </SectionCard>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <SectionCard title="A · Sender analysis" subtitle="Who sent it and who replies" icon={<AtSign className="h-3.5 w-3.5" />}>
                  <dl className="space-y-2">
                    <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2">
                      <dt className="text-[9.5px] tracking-wide text-faint uppercase">Display name & address</dt>
                      <dd className="mt-0.5 break-all font-mono text-[11px] text-ink">{activeAnalysis.sender || "Not provided"}</dd>
                    </div>
                    <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2">
                      <dt className="text-[9.5px] tracking-wide text-faint uppercase">Reply-To</dt>
                      <dd className="mt-0.5 break-all font-mono text-[11px] text-ink">{activeAnalysis.reply_to || "Not set"}</dd>
                    </div>
                    <div
                      className={cn(
                        "rounded-lg border px-3 py-2",
                        activeAnalysis.reply_to && activeAnalysis.reply_to !== activeAnalysis.sender
                          ? "border-warn/30 bg-warn/[0.06]"
                          : "border-ok/25 bg-ok/[0.05]",
                      )}
                    >
                      <p className="flex items-center gap-1.5 text-[11px] font-medium">
                        {activeAnalysis.reply_to && activeAnalysis.reply_to !== activeAnalysis.sender ? (
                          <>
                            <CircleAlert className="h-3.5 w-3.5 text-warn" />
                            <span className="text-warn">Reply-To mismatch</span>
                          </>
                        ) : (
                          <>
                            <CircleCheck className="h-3.5 w-3.5 text-ok" />
                            <span className="text-ok">Reply-To consistent</span>
                          </>
                        )}
                      </p>
                      <p className="mt-1 text-[10px] leading-relaxed text-muted">
                        A mismatch means replies go to a different domain than the sender claims, a common impersonation technique.
                      </p>
                    </div>
                  </dl>
                </SectionCard>

                <SectionCard title="B · Lookalike domain detection" subtitle="Visually similar to a trusted brand" icon={<Fingerprint className="h-3.5 w-3.5" />}>
                  <div className="rounded-lg border border-line bg-canvas/40 px-3 py-3">
                    <div className="flex items-center justify-between text-[10px]">
                      <span className="text-muted">Similarity score</span>
                      <span className={cn("tnum font-semibold", activeAnalysis.lookalike_match.is_lookalike ? "text-crit" : "text-ok")}>
                        {Math.round(activeAnalysis.lookalike_match.similarity * 100)}%
                      </span>
                    </div>
                    <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-ink/[0.05]">
                      <div
                        className={cn("h-full rounded-full", activeAnalysis.lookalike_match.is_lookalike ? "bg-crit" : "bg-ok")}
                        style={{ width: `${activeAnalysis.lookalike_match.similarity * 100}%` }}
                      />
                    </div>
                    <p className="mt-2 text-[11px] text-ink">
                      {activeAnalysis.lookalike_match.is_lookalike
                        ? `Impersonates ${activeAnalysis.lookalike_match.matched_trusted}`
                        : "No trusted-domain impersonation detected"}
                    </p>
                    {activeAnalysis.lookalike_match.reason && (
                      <p className="mt-1 text-[10px] leading-relaxed text-muted">{activeAnalysis.lookalike_match.reason}</p>
                    )}
                  </div>
                  <div className="mt-2.5 flex flex-wrap gap-1.5">
                    {["Character substitution", "Missing characters", "Extra characters", "Reordered characters", "Unicode confusables"].map((t) => (
                      <Badge key={t} tone={activeAnalysis.lookalike_match.is_lookalike ? "crit" : "muted"}>{t}</Badge>
                    ))}
                  </div>
                  <p className="mt-2.5 text-[10px] leading-relaxed text-faint">
                    Attackers register domains that look almost identical to real brands so recipients trust a quick glance.
                  </p>
                </SectionCard>
              </div>

              <SectionCard title="C · Email authentication" subtitle="SPF, DKIM and DMARC results" icon={<BadgeCheck className="h-3.5 w-3.5" />}>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                  <AuthBadge label="SPF" status={activeAnalysis.spf_status} explanation="Confirms the sending server is authorised by the domain owner." />
                  <AuthBadge label="DKIM" status={activeAnalysis.dkim_status} explanation="Cryptographic signature proving the message was not altered in transit." />
                  <AuthBadge label="DMARC" status={activeAnalysis.dmarc_status} explanation="Tells receivers what to do when SPF or DKIM fail for the domain." />
                </div>
              </SectionCard>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <SectionCard title="D · Content analysis" subtitle="Social-engineering indicators" icon={<ShieldAlert className="h-3.5 w-3.5" />}>
                  <ul className="space-y-1.5">
                    {activeAnalysis.content_risk_indicators.map((indicator, i) => (
                      <li key={i} className="flex items-start gap-2 rounded-lg border border-warn/20 bg-warn/[0.05] px-3 py-2 text-[11px] leading-relaxed text-muted">
                        <CircleAlert className="mt-0.5 h-3 w-3 shrink-0 text-warn" /> {indicator}
                      </li>
                    ))}
                    {activeAnalysis.content_risk_indicators.length === 0 && (
                      <li className="flex items-start gap-2 rounded-lg border border-ok/20 bg-ok/[0.05] px-3 py-2 text-[11px] text-muted">
                        <CircleCheck className="mt-0.5 h-3 w-3 shrink-0 text-ok" /> No social-engineering language detected.
                      </li>
                    )}
                  </ul>
                  <div className="mt-3 flex items-center justify-between rounded-lg border border-line bg-canvas/40 px-3 py-2">
                    <span className="flex items-center gap-1.5 text-[10px] text-muted"><Paperclip className="h-3 w-3" /> Attachments</span>
                    <span className="text-[10px] text-faint">None detected in this message</span>
                  </div>
                </SectionCard>

                <SectionCard title="Extracted links" subtitle="Passively inspected destinations" icon={<Link2 className="h-3.5 w-3.5" />} bodyClassName="p-2">
                  {activeAnalysis.links.length > 0 ? (
                    <ul className="space-y-1">
                      {activeAnalysis.links.map((link) => {
                        const suspicious = activeAnalysis.suspicious_links.includes(link);
                        return (
                          <li
                            key={link}
                            className={cn(
                              "flex items-start gap-2 rounded-lg border px-2.5 py-2",
                              suspicious ? "border-crit/25 bg-crit/[0.05]" : "border-line bg-canvas/40",
                            )}
                          >
                            {suspicious ? (
                              <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-crit" />
                            ) : (
                              <Link2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-faint" />
                            )}
                            <span className="min-w-0 flex-1 break-all font-mono text-[10px] text-muted">{link}</span>
                            {suspicious && <Badge tone="crit">Suspicious</Badge>}
                          </li>
                        );
                      })}
                    </ul>
                  ) : (
                    <EmptyState title="No links found" description="This email did not contain extractable links." icon={<Link2 className="h-5 w-5" />} />
                  )}
                </SectionCard>
              </div>
            </>
          )}
        </div>
      </div>
      )}
    </div>
  );
}
