import { useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  BookOpen,
  HelpCircle,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { MODULE_META, type ModuleKey } from "../../services/authApi";
import { useAuth } from "../../components/auth/AuthContext";
import { DataStateBadge, FirstLoginWalkthrough } from "../../components/ui/InfoTip";
import { Button } from "../../components/ui/Button";

const ORDERED_MODULES: ModuleKey[] = [
  "ip_intel",
  "email_security",
  "sms_intel",
  "caller_intel",
  "threat_correlation",
  "endpoint_security",
  "globe",
  "incidents",
  "reports",
  "user_management",
  "settings",
];

const RISK_BANDS = [
  { range: "0 – 29", label: "Low Risk", color: "text-ok", desc: "Routine activity with no major warning signs detected." },
  { range: "30 – 59", label: "Moderate Risk", color: "text-warn", desc: "Some unusual signals worth double-checking before trusting." },
  { range: "60 – 79", label: "High Risk", color: "text-orange-400", desc: "Strong indicators of suspicious or unsafe behavior. Review promptly." },
  { range: "80 – 100", label: "Critical Risk", color: "text-crit", desc: "Severe risk signals detected. Pause sensitive actions and investigate immediately." },
];

export function HelpSupportPage() {
  const { hasModule } = useAuth();
  const [tourOpen, setTourOpen] = useState(false);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 rounded-2xl border border-line bg-panel p-6">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-ink">
            <HelpCircle className="h-5 w-5 text-cyan" />
            Help &amp; Support
          </h1>
          <p className="mt-1 max-w-2xl text-xs leading-relaxed text-muted">
            New to cybersecurity? This plain-English guide explains what every CyberCraK module does, how risk scores work, and how to tell real data apart from demo examples.
          </p>
        </div>
        <Button variant="primary" onClick={() => setTourOpen(true)}>
          <Sparkles className="h-3.5 w-3.5" />
          Replay Quick Tour
        </Button>
      </div>

      {/* Understanding Data Labels */}
      <section className="rounded-xl border border-line bg-panel p-5">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
          <ShieldCheck className="h-4 w-4 text-cyan" />
          Understanding Data Labels
        </h2>
        <p className="mt-1 text-xs text-muted">
          CyberCraK never mixes sample data with real security records. Look for these badges on dashboards, maps, and reports:
        </p>
        <div className="mt-4 grid gap-3 sm:grid-cols-3">
          <div className="rounded-lg border border-line bg-surface/50 p-3.5">
            <DataStateBadge state="LIVE_DATA" />
            <p className="mt-2 text-xs text-muted">
              Real checks, authenticated agents, or verified webhooks recorded by CyberCraK.
            </p>
          </div>
          <div className="rounded-lg border border-line bg-surface/50 p-3.5">
            <DataStateBadge state="DEMO_DATA" />
            <p className="mt-2 text-xs text-muted">
              Clearly labeled synthetic examples for training or exploring how a feature works.
            </p>
          </div>
          <div className="rounded-lg border border-line bg-surface/50 p-3.5">
            <DataStateBadge state="NO_DATA_AVAILABLE" />
            <p className="mt-2 text-xs text-muted">
              Honest empty state shown when no live records exist yet — never filled with fake numbers.
            </p>
          </div>
        </div>
      </section>

      {/* Risk Scores Explained */}
      <section className="rounded-xl border border-line bg-panel p-5">
        <h2 className="text-sm font-semibold text-ink">How Risk Scores Work (0–100)</h2>
        <p className="mt-1 text-xs text-muted">
          Whenever CyberCraK inspects a device, IP address, email, text message, or phone call, it calculates a simple score from 0 (safest) to 100 (highest risk):
        </p>
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {RISK_BANDS.map((band) => (
            <div key={band.range} className="rounded-lg border border-line bg-surface/50 p-3.5">
              <div className="font-mono text-[11px] text-faint">{band.range}</div>
              <div className={`mt-1 text-sm font-semibold ${band.color}`}>{band.label}</div>
              <p className="mt-1 text-xs leading-relaxed text-muted">{band.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Module Guide */}
      <section className="rounded-xl border border-line bg-panel p-5">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
          <BookOpen className="h-4 w-4 text-cyan" />
          What Each CyberCraK Module Does
        </h2>
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {ORDERED_MODULES.map((m) => {
            const info = MODULE_META[m];
            const allowed = hasModule(m);
            return (
              <div key={m} className="flex flex-col justify-between rounded-lg border border-line bg-surface/50 p-4">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] uppercase tracking-wider text-faint">{info.group}</span>
                    {!allowed && (
                      <span className="rounded bg-panel px-1.5 py-0.5 text-[9.5px] text-faint">
                        Restricted
                      </span>
                    )}
                  </div>
                  <h3 className="mt-1 text-sm font-semibold text-ink">{info.label}</h3>
                  <p className="mt-1 text-xs leading-relaxed text-muted">{info.shortDesc}</p>
                </div>
                {allowed && (
                  <Link
                    to={info.route}
                    className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-cyan hover:underline"
                  >
                    Go to module <ArrowRight className="h-3 w-3" />
                  </Link>
                )}
              </div>
            );
          })}
        </div>
      </section>

      <FirstLoginWalkthrough open={tourOpen} onClose={() => setTourOpen(false)} />
    </div>
  );
}
