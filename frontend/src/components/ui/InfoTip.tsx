import { useState, type ReactNode } from "react";
import { ChevronDown, ChevronRight, HelpCircle, Info, Sparkles, X } from "lucide-react";
import { cn } from "../../lib/utils";
import { Button } from "./Button";

export function InfoTip({ text, className }: { text: string; className?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <span className={cn("relative inline-flex items-center align-middle", className)}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        onMouseEnter={() => setOpen(true)}
        onMouseLeave={() => setOpen(false)}
        aria-label={text}
        className="cursor-pointer rounded-full p-0.5 text-faint transition hover:text-cyan focus:outline-none"
      >
        <Info className="h-3.5 w-3.5" />
      </button>
      {open && (
        <span
          role="tooltip"
          className="absolute bottom-full left-1/2 z-50 mb-1.5 w-56 -translate-x-1/2 rounded-lg border border-line-strong bg-raised p-2.5 text-left text-[11px] font-normal leading-snug text-ink shadow-xl"
        >
          {text}
        </span>
      )}
    </span>
  );
}

export function DataStateBadge({
  state,
  className,
}: {
  state: "LIVE_DATA" | "DEMO_DATA" | "NO_DATA_AVAILABLE" | "LIVE" | "DEMO" | "OFFLINE";
  className?: string;
}) {
  const map: Record<string, { label: string; style: string; dot: string }> = {
    LIVE_DATA: { label: "LIVE DATA", style: "border-ok/35 bg-ok/10 text-ok", dot: "bg-ok" },
    LIVE: { label: "LIVE DATA", style: "border-ok/35 bg-ok/10 text-ok", dot: "bg-ok" },
    DEMO_DATA: { label: "DEMO DATA", style: "border-warn/35 bg-warn/10 text-warn", dot: "bg-warn" },
    DEMO: { label: "DEMO DATA", style: "border-warn/35 bg-warn/10 text-warn", dot: "bg-warn" },
    NO_DATA_AVAILABLE: {
      label: "NO DATA AVAILABLE",
      style: "border-line-strong bg-surface text-muted",
      dot: "bg-faint",
    },
    OFFLINE: {
      label: "OFFLINE SNAPSHOT",
      style: "border-line-strong bg-surface text-muted",
      dot: "bg-cyan",
    },
  };
  const cfg = map[state] ?? map.NO_DATA_AVAILABLE;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider",
        cfg.style,
        className,
      )}
    >
      <span className={cn("h-1.5 w-1.5 rounded-full", cfg.dot)} />
      {cfg.label}
    </span>
  );
}

export function TechnicalDetails({
  title = "Technical Details",
  children,
  defaultOpen = false,
}: {
  title?: string;
  children: ReactNode;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="rounded-xl border border-line bg-surface/40">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full cursor-pointer items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-medium text-muted transition hover:text-ink"
      >
        <span className="flex items-center gap-2">
          {open ? <ChevronDown className="h-3.5 w-3.5 text-cyan" /> : <ChevronRight className="h-3.5 w-3.5 text-faint" />}
          {title}
        </span>
        <span className="font-mono text-[10px] text-faint">{open ? "HIDE" : "EXPAND"}</span>
      </button>
      {open && <div className="border-t border-line/70 px-3.5 py-3 text-xs text-muted">{children}</div>}
    </div>
  );
}

const WALKTHROUGH_STEPS = [
  {
    title: "Your Personalized Command Dashboard",
    body: "Start on Dashboard to see your role, assigned security modules, real-time alert counts, and connected integration status — without clutter.",
  },
  {
    title: "Organized Left Navigation",
    body: "Modules are grouped into Threat Intelligence (IP, Email, SMS, Caller, Correlation), Endpoint Security (all 10 device views), Global Threat Globe, Incidents, and Reports. You only see modules your account has permission to use.",
  },
  {
    title: "Live Data vs. Demo Data",
    body: "CyberCraK never mixes test data with real operations. Look for the LIVE DATA, DEMO DATA, or NO DATA AVAILABLE badges at the top of pages and reports.",
  },
  {
    title: "Simple Help Whenever You Need It",
    body: "Hover any info icon for plain-English explanations, open expandable Technical Details only when you want raw data, visit Help & Support, or switch the AI Assistant between Simple and Technical explanations.",
  },
];

export function FirstLoginWalkthrough({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const [step, setStep] = useState(0);
  if (!open) return null;
  const current = WALKTHROUGH_STEPS[step];
  const isLast = step === WALKTHROUGH_STEPS.length - 1;

  return (
    <div
      className="fixed inset-0 z-[120] flex items-center justify-center bg-canvas/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="CyberCraK guided walkthrough"
    >
      <div className="w-full max-w-md rounded-2xl border border-line-strong bg-panel p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <span className="inline-flex items-center gap-1.5 rounded-md border border-cyan/30 bg-cyan/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan">
            <Sparkles className="h-3 w-3" />
            QUICK TOUR · {step + 1} / {WALKTHROUGH_STEPS.length}
          </span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close walkthrough"
            className="cursor-pointer rounded-md p-1 text-faint hover:bg-ink/5 hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <h2 className="mt-4 text-lg font-semibold text-ink">{current.title}</h2>
        <p className="mt-2 text-xs leading-relaxed text-muted">{current.body}</p>

        <div className="mt-5 flex items-center gap-1.5">
          {WALKTHROUGH_STEPS.map((_, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => setStep(idx)}
              aria-label={`Step ${idx + 1}`}
              className={cn(
                "h-1.5 cursor-pointer rounded-full transition-all",
                idx === step ? "w-7 bg-cyan" : "w-2 bg-line-strong hover:bg-muted",
              )}
            />
          ))}
        </div>

        <div className="mt-6 flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer text-xs text-muted hover:text-ink"
          >
            Skip tour
          </button>
          <div className="flex items-center gap-2">
            {step > 0 && (
              <Button variant="ghost" onClick={() => setStep((s) => s - 1)}>
                Back
              </Button>
            )}
            {isLast ? (
              <Button variant="primary" onClick={onClose}>
                <HelpCircle className="h-3.5 w-3.5" />
                Get Started
              </Button>
            ) : (
              <Button variant="primary" onClick={() => setStep((s) => s + 1)}>
                Next
              </Button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
