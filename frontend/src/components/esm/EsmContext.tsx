import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { Radio, ShieldAlert, WifiOff } from "lucide-react";
import { cn } from "../../lib/utils";
import type { EndpointStatus, EsmDataMode, EsmSecurityEvent, RiskCategory } from "../../services/esmApi";
import { withStreamToken } from "../../services/authApi";
import { useAuth } from "../auth/AuthContext";
import { useDataMode } from "../../context/DataModeContext";
import { Badge, type Tone } from "../ui/Badge";

interface EsmContextValue {
  mode: EsmDataMode;
  setMode: (mode: EsmDataMode) => void;
  sseStatus: "CONNECTED" | "CONNECTING" | "DISCONNECTED";
  livePushEvents: EsmSecurityEvent[];
}

const EsmContext = createContext<EsmContextValue>({
  mode: "DEMO",
  setMode: () => {},
  sseStatus: "CONNECTING",
  livePushEvents: [],
});

const STORAGE_KEY = "cyberkill.esm.mode.v1";

export function EsmProvider({ children }: { children: ReactNode }) {
  const { user, hasModule } = useAuth();
  const globalDataMode = useDataMode();
  const [mode, setModeState] = useState<EsmDataMode>(() => globalDataMode.mode);
  const [sseStatus, setSseStatus] = useState<"CONNECTED" | "CONNECTING" | "DISCONNECTED">("DISCONNECTED");
  const [livePushEvents, setLivePushEvents] = useState<EsmSecurityEvent[]>([]);

  // Follow global DEMO/LIVE mode toggle (preserve explicit OFFLINE snapshot until global changes)
  useEffect(() => {
    setModeState(globalDataMode.mode);
  }, [globalDataMode.mode]);

  const setMode = (next: EsmDataMode) => {
    setModeState(next);
    if (next === "DEMO" || next === "LIVE") {
      globalDataMode.setMode(next);
    }
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      /* ignore storage errors */
    }
  };

  const canStream = Boolean(user && hasModule("endpoint_security"));

  useEffect(() => {
    if (!canStream) {
      setSseStatus("DISCONNECTED");
      return;
    }
    setSseStatus("CONNECTING");
    const base = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";
    const es = new EventSource(withStreamToken(`${base}/esm/events/stream`), { withCredentials: true });
    es.addEventListener("connected", () => setSseStatus("CONNECTED"));
    es.addEventListener("esm_event", (evt: MessageEvent) => {
      try {
        const parsed = JSON.parse(evt.data) as EsmSecurityEvent;
        setLivePushEvents((prev) => [parsed, ...prev].slice(0, 100));
      } catch {
        /* ignore malformed event */
      }
    });
    es.onerror = () => setSseStatus("DISCONNECTED");
    return () => es.close();
  }, [canStream, user?.id]);

  return (
    <EsmContext.Provider value={{ mode, setMode, sseStatus, livePushEvents }}>
      {children}
    </EsmContext.Provider>
  );
}

export function useEsm() {
  return useContext(EsmContext);
}

export function EsmModeBar({ lastSnapshotAt }: { lastSnapshotAt?: string | null }) {
  const { mode, setMode, sseStatus } = useEsm();

  const modes: { id: EsmDataMode; label: string; desc: string }[] = [
    { id: "LIVE", label: "Live Mode", desc: "Authenticated endpoint agents only" },
    { id: "DEMO", label: "Demo Mode", desc: "Labeled synthetic telemetry" },
    { id: "OFFLINE", label: "Offline Snapshot", desc: "Last received state" },
  ];

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-panel/70 px-3.5 py-2.5 backdrop-blur">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="ESM data mode">
          {modes.map((m) => (
            <button
              key={m.id}
              type="button"
              onClick={() => setMode(m.id)}
              title={m.desc}
              className={cn(
                "cursor-pointer rounded-lg px-3 py-1.5 text-xs font-medium transition",
                mode === m.id
                  ? m.id === "LIVE"
                    ? "bg-ok/20 text-ok ring-1 ring-ok/40"
                    : m.id === "OFFLINE"
                      ? "bg-raised text-ink ring-1 ring-line-strong"
                      : "bg-warn/20 text-warn ring-1 ring-warn/40"
                  : "text-muted hover:bg-ink/5 hover:text-ink",
              )}
            >
              {m.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted">
          <span className="inline-flex items-center gap-1.5">
            <Radio className={cn("h-3.5 w-3.5", sseStatus === "CONNECTED" ? "text-ok" : "text-warn")} />
            Stream: <strong className="text-ink">{sseStatus}</strong>
          </span>
          {lastSnapshotAt && (
            <span>
              Snapshot: <span className="font-mono text-ink">{new Date(lastSnapshotAt).toLocaleString()}</span>
            </span>
          )}
        </div>
      </div>

      {mode === "DEMO" && (
        <div className="flex items-center gap-2 rounded-lg border border-warn/30 bg-warn/10 px-3.5 py-2 text-xs text-warn">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>
            <strong>DEMO MODE:</strong> Displaying clearly labeled synthetic endpoint data for evaluation. Simulated records are strictly isolated from LIVE endpoint telemetry.
          </span>
        </div>
      )}
      {mode === "OFFLINE" && (
        <div className="flex items-center gap-2 rounded-lg border border-line-strong bg-raised/70 px-3.5 py-2 text-xs text-muted">
          <WifiOff className="h-4 w-4 shrink-0 text-cyan" />
          <span>
            <strong>OFFLINE SNAPSHOT:</strong> Showing last successfully received endpoint state{lastSnapshotAt ? ` (${new Date(lastSnapshotAt).toLocaleString()})` : ""}. Live streaming updates are paused in this view.
          </span>
        </div>
      )}
      {mode === "LIVE" && (
        <div className="flex items-center gap-2 rounded-lg border border-ok/30 bg-ok/10 px-3.5 py-2 text-xs text-ok">
          <Radio className="h-4 w-4 shrink-0" />
          <span>
            <strong>LIVE MODE:</strong> Only authenticated registered endpoint agents and verified submissions appear here. Zero synthetic events are mixed into LIVE telemetry.
          </span>
        </div>
      )}
    </div>
  );
}

export function EndpointStatusBadge({ status }: { status: EndpointStatus }) {
  const map: Record<EndpointStatus, Tone> = {
    Protected: "ok",
    Monitoring: "cyan",
    Warning: "warn",
    Critical: "crit",
    Offline: "muted",
  };
  return (
    <Badge tone={map[status]} dot className={status === "Critical" ? "animate-pulse" : undefined}>
      {status}
    </Badge>
  );
}

export function RiskScoreBadge({ score, category }: { score: number; category: RiskCategory }) {
  const tone: Tone =
    category === "Critical" || category === "High" ? "crit" : category === "Moderate" ? "warn" : "ok";
  return (
    <Badge tone={tone} dot>
      <span className="tnum font-semibold">{score}/100</span>
      <span>{category}</span>
    </Badge>
  );
}

export function formatRelative(iso: string) {
  const diff = Math.max(0, Date.now() - new Date(iso).getTime());
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return "Just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}
