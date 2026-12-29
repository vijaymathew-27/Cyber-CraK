import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useNavigate } from "react-router-dom";
import { LogOut, ShieldAlert, X } from "lucide-react";
import { useAuth } from "../auth/AuthContext";
import { authApi, type AuthUser, type ModuleKey } from "../../services/authApi";
import { CyberKillHudEmblem } from "./CyberKillHudEmblem";
import { cn } from "../../lib/utils";

export type TransitionPhase = "idle" | "booting" | "assembling" | "shutting_down";

interface SystemTransitionContextValue {
  phase: TransitionPhase;
  booting: boolean;
  shuttingDown: boolean;
  assembling: boolean;
  startBootSequence: (user: AuthUser, targetRoute: string) => void;
  requestLogout: () => void;
  cancelLogout: () => void;
  confirmLogoutNow: () => Promise<void>;
}

const SystemTransitionContext = createContext<SystemTransitionContextValue | null>(null);

const THREAT_INTEL_MODULES: ModuleKey[] = [
  "ip_intel",
  "email_security",
  "sms_intel",
  "caller_intel",
  "threat_correlation",
];

function getModuleInitHeadline(user: AuthUser | null): string {
  if (!user) return "INITIALIZING CYBERKILL ENVIRONMENT";
  if (user.is_admin || user.role === "SUPER_ADMIN" || user.modules.includes("user_management")) {
    return "INITIALIZING CYBERKILL COMMAND CENTER";
  }
  if (user.modules.length === 0) {
    return "INITIALIZING ACCESS REQUEST PORTAL";
  }
  if (user.modules.length === 1) {
    const only = user.modules[0];
    if (only === "endpoint_security") return "INITIALIZING ENDPOINT SECURITY MODULE";
    if (THREAT_INTEL_MODULES.includes(only)) return "INITIALIZING THREAT INTELLIGENCE MODULE";
    if (only === "globe") return "INITIALIZING GLOBAL THREAT GLOBE";
    if (only === "incidents") return "INITIALIZING INCIDENT RESPONSE MODULE";
    if (only === "reports") return "INITIALIZING ANALYTICS & REPORTS MODULE";
    if (only === "settings") return "INITIALIZING SYSTEM SETTINGS";
  }
  const hasOnlyThreatIntel = user.modules.every((m) => THREAT_INTEL_MODULES.includes(m));
  if (hasOnlyThreatIntel) {
    return "INITIALIZING THREAT INTELLIGENCE MODULE";
  }
  return "INITIALIZING CYBERKILL WORKSPACE";
}

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined") return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

const BOOT_STEPS = (moduleHeadline: string) => [
  "INITIALIZING SECURE ACCESS",
  "VERIFYING USER CREDENTIALS",
  "ACCESS GRANTED",
  moduleHeadline,
  "ESTABLISHING MODULE CONNECTIONS",
  "CYBERKILL SYSTEM ONLINE",
];

const SHUTDOWN_STEPS = [
  "INITIATING SECURE SHUTDOWN",
  "CLOSING ACTIVE MODULES",
  "ENDING SECURE SESSION",
  "CYBERKILL SYSTEM OFFLINE",
  "SECURE ACCESS TERMINAL",
];

export function SystemTransitionProvider({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const [phase, setPhase] = useState<TransitionPhase>("idle");
  const [stepIndex, setStepIndex] = useState(0);
  const [progress, setProgress] = useState(0);
  const [activeUserLabel, setActiveUserLabel] = useState<string>("");
  const [activeRoleLabel, setActiveRoleLabel] = useState<string>("");
  const [moduleHeadline, setModuleHeadline] = useState<string>(
    "INITIALIZING CYBERKILL COMMAND CENTER",
  );
  const [logoutModalOpen, setLogoutModalOpen] = useState(false);

  const timersRef = useRef<number[]>([]);
  const logoutInFlightRef = useRef(false);
  const bootInFlightRef = useRef(false);

  const clearAllTimers = useCallback(() => {
    for (const id of timersRef.current) {
      window.clearTimeout(id);
    }
    timersRef.current = [];
  }, []);

  useEffect(() => clearAllTimers, [clearAllTimers]);

  // Close logout modal on Escape
  useEffect(() => {
    if (!logoutModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setLogoutModalOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [logoutModalOpen]);

  const schedule = useCallback((fn: () => void, ms: number) => {
    const id = window.setTimeout(fn, ms);
    timersRef.current.push(id);
    return id;
  }, []);

  const startBootSequence = useCallback(
    (signedInUser: AuthUser, targetRoute: string) => {
      if (bootInFlightRef.current) return;
      bootInFlightRef.current = true;
      clearAllTimers();

      const headline = getModuleInitHeadline(signedInUser);
      setModuleHeadline(headline);
      setActiveUserLabel(signedInUser.full_name || signedInUser.username);
      setActiveRoleLabel(signedInUser.role_label);

      // Zero-delay path for reduced-motion accessibility
      if (prefersReducedMotion()) {
        navigate(targetRoute, { replace: true });
        setPhase("idle");
        bootInFlightRef.current = false;
        return;
      }

      setStepIndex(0);
      setProgress(12);
      setPhase("booting");

      // Step timeline (~2.5s total boot, then ~0.85s dashboard assembly)
      schedule(() => {
        setStepIndex(1);
        setProgress(28);
      }, 360);

      schedule(() => {
        setStepIndex(2);
        setProgress(48);
      }, 780);

      schedule(() => {
        setStepIndex(3);
        setProgress(68);
        // Mount the authorized target route cleanly underneath the overlay
        navigate(targetRoute, { replace: true });
      }, 1180);

      schedule(() => {
        setStepIndex(4);
        setProgress(86);
      }, 1680);

      schedule(() => {
        setStepIndex(5);
        setProgress(100);
      }, 2120);

      schedule(() => {
        // Begin dashboard assembly reveal
        setPhase("assembling");
      }, 2500);

      schedule(() => {
        setPhase("idle");
        bootInFlightRef.current = false;
      }, 3380);
    },
    [clearAllTimers, navigate, schedule],
  );

  const requestLogout = useCallback(() => {
    if (logoutInFlightRef.current || phase === "shutting_down") return;
    setLogoutModalOpen(true);
  }, [phase]);

  const cancelLogout = useCallback(() => {
    setLogoutModalOpen(false);
  }, []);

  const confirmLogoutNow = useCallback(async () => {
    if (logoutInFlightRef.current) return;
    logoutInFlightRef.current = true;
    setLogoutModalOpen(false);
    clearAllTimers();

    // SECURITY FIRST: Immediately invalidate the backend session & token without waiting for animation.
    const backendLogoutPromise = authApi.logout().catch(() => {
      /* Even if network fails, client state will be cleared */
    });

    if (prefersReducedMotion()) {
      await backendLogoutPromise;
      await logout().catch(() => undefined);
      navigate("/login", { replace: true });
      setPhase("idle");
      logoutInFlightRef.current = false;
      return;
    }

    setActiveUserLabel(user?.full_name || user?.username || "");
    setStepIndex(0);
    setProgress(100);
    setPhase("shutting_down");

    schedule(() => {
      setStepIndex(1);
      setProgress(74);
    }, 420);

    schedule(() => {
      setStepIndex(2);
      setProgress(48);
    }, 880);

    schedule(() => {
      setStepIndex(3);
      setProgress(18);
    }, 1360);

    schedule(() => {
      setStepIndex(4);
      setProgress(0);
    }, 1820);

    // Guarantee logout finishes cleanly & returns to login terminal
    schedule(() => {
      void (async () => {
        await backendLogoutPromise;
        await logout().catch(() => undefined);
        navigate("/login", { replace: true });
        setPhase("idle");
        logoutInFlightRef.current = false;
      })();
    }, 2280);
  }, [clearAllTimers, logout, navigate, schedule, user]);

  const value = useMemo<SystemTransitionContextValue>(
    () => ({
      phase,
      booting: phase === "booting",
      shuttingDown: phase === "shutting_down",
      assembling: phase === "assembling",
      startBootSequence,
      requestLogout,
      cancelLogout,
      confirmLogoutNow,
    }),
    [phase, startBootSequence, requestLogout, cancelLogout, confirmLogoutNow],
  );

  const bootMessages = useMemo(() => BOOT_STEPS(moduleHeadline), [moduleHeadline]);
  const currentMessage =
    phase === "shutting_down"
      ? SHUTDOWN_STEPS[Math.min(stepIndex, SHUTDOWN_STEPS.length - 1)]
      : bootMessages[Math.min(stepIndex, bootMessages.length - 1)];

  const isGrantedStep = phase === "booting" && stepIndex >= 2 && stepIndex <= 2;

  return (
    <SystemTransitionContext.Provider value={value}>
      {/* App shell / route content */}
      <div
        className={cn(
          phase === "shutting_down" && "pointer-events-none select-none",
        )}
      >
        {children}
      </div>

      {/* Full-screen Cinematic Boot & Assembly Overlay */}
      {(phase === "booting" || phase === "assembling") && (
        <div
          className={cn(
            "fixed inset-0 z-[260] flex flex-col items-center justify-center overflow-hidden bg-[#03060d]",
            phase === "assembling" && "ck-boot-overlay-exit pointer-events-none",
          )}
          role="status"
          aria-live="polite"
        >
          {/* Precision grid backdrop */}
          <div
            className="pointer-events-none absolute inset-0 opacity-60"
            style={{
              backgroundImage:
                "linear-gradient(to right, rgb(56 189 248 / 0.05) 1px, transparent 1px), linear-gradient(to bottom, rgb(56 189 248 / 0.05) 1px, transparent 1px)",
              backgroundSize: "48px 48px",
            }}
          />

          {/* Expanding energy shockwave ring */}
          <div
            className={cn(
              "pointer-events-none absolute h-64 w-64 rounded-full border border-cyan/50",
              phase === "assembling" ? "ck-energy-burst-exit" : "ck-energy-burst",
            )}
          />

          {/* Holographic horizontal & vertical guide lines */}
          <div className="ck-holo-line-h pointer-events-none absolute inset-x-0 top-1/2 h-px bg-gradient-to-r from-transparent via-cyan/45 to-transparent" />
          <div className="ck-holo-line-v pointer-events-none absolute inset-y-0 left-1/2 w-px bg-gradient-to-b from-transparent via-cyan/25 to-transparent" />

          {/* Scanning beam */}
          <div className="ck-scan-beam-fast pointer-events-none absolute inset-x-0 h-24 bg-gradient-to-b from-transparent via-cyan/[0.11] to-transparent" />

          {/* Central HUD emblem */}
          <div className="relative flex items-center justify-center">
            <CyberKillHudEmblem
              mode={isGrantedStep ? "granted" : "boot"}
              size={320}
              showCoreIcon
              showCoordinates
              className="scale-[0.82] sm:scale-100"
            />
          </div>

          {/* Readout block */}
          <div className="relative z-10 mt-2 flex w-full max-w-md flex-col items-center px-6 text-center">
            <p className="font-mono text-[10px] tracking-[0.28em] text-cyan/80">
              CYBERKILL OS · SECURE INITIALIZATION
            </p>
            <p
              key={currentMessage}
              className={cn(
                "ck-text-step mt-2 font-mono text-xs font-semibold tracking-[0.14em] sm:text-sm",
                stepIndex === 2 ? "text-ok" : "text-ink",
              )}
            >
              {currentMessage}
            </p>

            {/* Clean linear progress track */}
            <div className="mt-4 h-[2px] w-full max-w-xs overflow-hidden rounded-full bg-slate-800/90">
              <div
                className={cn(
                  "h-full transition-all duration-300 ease-out",
                  stepIndex === 2 ? "bg-ok" : "bg-cyan",
                )}
                style={{ width: `${progress}%` }}
              />
            </div>

            {/* Minimal verified identity context (no passwords or tokens ever) */}
            <div className="mt-3 flex flex-wrap items-center justify-center gap-2 font-mono text-[10px] tracking-[0.1em] text-slate-400">
              {activeUserLabel && <span>{activeUserLabel}</span>}
              {activeUserLabel && activeRoleLabel && <span aria-hidden>·</span>}
              {activeRoleLabel && <span className="text-cyan/75">{activeRoleLabel}</span>}
            </div>

            {/* Technical step dots */}
            <div className="mt-4 flex items-center gap-2" aria-hidden>
              {bootMessages.map((_, idx) => (
                <span
                  key={idx}
                  className={cn(
                    "h-1 transition-all duration-300",
                    idx < stepIndex
                      ? "w-4 bg-cyan"
                      : idx === stepIndex
                        ? "w-6 bg-cyan"
                        : "w-2 bg-slate-700",
                  )}
                />
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Full-screen Reverse Shutdown Logout Overlay */}
      {phase === "shutting_down" && (
        <div
          className="ck-shutdown-backdrop fixed inset-0 z-[270] flex flex-col items-center justify-center overflow-hidden bg-[#03060d]"
          role="status"
          aria-live="polite"
        >
          {/* Retracting holographic lines */}
          <div className="ck-holo-retract-h pointer-events-none absolute inset-x-0 top-1/2 h-px bg-gradient-to-r from-transparent via-cyan/45 to-transparent" />
          <div className="ck-holo-retract-v pointer-events-none absolute inset-y-0 left-1/2 w-px bg-gradient-to-b from-transparent via-cyan/25 to-transparent" />

          {/* Contracting HUD emblem */}
          <div className="relative flex items-center justify-center">
            <CyberKillHudEmblem
              mode="shutdown"
              size={300}
              showCoreIcon
              showCoordinates={false}
              className="scale-[0.82] sm:scale-100"
            />
            {/* Final cyan core pin */}
            <span className="ck-shutdown-dot pointer-events-none absolute h-2 w-2 rounded-full bg-cyan" />
          </div>

          <div className="relative z-10 mt-2 flex w-full max-w-md flex-col items-center px-6 text-center">
            <p className="font-mono text-[10px] tracking-[0.28em] text-cyan/70">
              CYBERKILL OS · SESSION TERMINATION
            </p>
            <p
              key={currentMessage}
              className="ck-text-step mt-2 font-mono text-xs font-semibold tracking-[0.14em] text-ink sm:text-sm"
            >
              {currentMessage}
            </p>
            <div className="mt-4 h-[2px] w-full max-w-xs overflow-hidden rounded-full bg-slate-800/90">
              <div
                className="h-full bg-cyan/80 transition-all duration-300 ease-out"
                style={{ width: `${progress}%` }}
              />
            </div>
            <p className="mt-3 font-mono text-[10px] tracking-[0.12em] text-slate-400">
              Session invalidated securely
              {activeUserLabel ? ` · ${activeUserLabel}` : ""}
            </p>
          </div>
        </div>
      )}

      {/* Clean Logout Confirmation Modal */}
      {logoutModalOpen && (
        <div
          className="fixed inset-0 z-[250] flex items-center justify-center bg-black/70 px-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="ck-logout-title"
        >
          <div className="relative w-full max-w-sm overflow-hidden rounded-xl border border-line-strong bg-[#0c1424] p-5 shadow-2xl">
            <span className="pointer-events-none absolute top-0 left-0 h-3 w-3 border-t border-l border-cyan/50" />
            <span className="pointer-events-none absolute top-0 right-0 h-3 w-3 border-t border-r border-cyan/50" />
            <span className="pointer-events-none absolute bottom-0 left-0 h-3 w-3 border-b border-l border-cyan/50" />
            <span className="pointer-events-none absolute right-0 bottom-0 h-3 w-3 border-r border-b border-cyan/50" />

            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="grid h-10 w-10 shrink-0 place-items-center rounded-lg border border-cyan/30 bg-cyan/10 text-cyan">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <div>
                  <h2 id="ck-logout-title" className="text-sm font-semibold text-ink">
                    Sign out of CyberKill?
                  </h2>
                  <p className="mt-0.5 text-xs text-muted">
                    Your active session will be terminated securely.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={cancelLogout}
                aria-label="Close confirmation"
                className="cursor-pointer rounded p-1 text-faint hover:bg-white/5 hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={cancelLogout}
                className="cursor-pointer rounded-md border border-line bg-surface px-3.5 py-2 text-xs font-medium text-ink transition hover:border-line-strong"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={confirmLogoutNow}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md bg-crit px-3.5 py-2 text-xs font-semibold text-white transition hover:opacity-90"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign Out
              </button>
            </div>
          </div>
        </div>
      )}
    </SystemTransitionContext.Provider>
  );
}

export function useSystemTransition(): SystemTransitionContextValue {
  const ctx = useContext(SystemTransitionContext);
  if (!ctx) {
    throw new Error("useSystemTransition must be used inside <SystemTransitionProvider>");
  }
  return ctx;
}
