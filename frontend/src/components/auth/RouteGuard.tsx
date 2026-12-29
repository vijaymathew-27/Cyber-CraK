import { useEffect, useState, type ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { CheckCircle2, Clock, Lock, LogOut, Send, ShieldAlert } from "lucide-react";
import { useAuth } from "./AuthContext";
import { authApi, MODULE_META, type AccessRequest, type ModuleKey } from "../../services/authApi";
import { Button } from "../ui/Button";
import { useToast } from "../ui/Toast";
import { CyberKillHudEmblem } from "../motion/CyberKillHudEmblem";
import { useSystemTransition } from "../motion/SystemTransitionContext";

function FullPageLoader() {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center bg-[#03060d] text-center">
      <CyberKillHudEmblem mode="authenticating" size={180} showCoreIcon />
      <p className="mt-2 font-mono text-xs tracking-[0.16em] text-ink">
        VERIFYING CYBERCRAK SESSION
      </p>
      <p className="mt-1 text-xs text-muted">Checking permissions securely</p>
    </div>
  );
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { isAuthenticated, loading } = useAuth();
  const location = useLocation();

  if (loading) return <FullPageLoader />;
  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }
  return <>{children}</>;
}

export function RequireModule({
  anyOf,
  moduleName,
  children,
}: {
  anyOf: ModuleKey[];
  moduleName?: string;
  children: ReactNode;
}) {
  const { user, loading, hasAnyModule } = useAuth();
  const location = useLocation();

  if (loading) return <FullPageLoader />;
  if (!user) return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  if (hasAnyModule(anyOf)) return <>{children}</>;

  return <AccessDeniedView requestedModules={anyOf} moduleName={moduleName} />;
}

export function AccessDeniedView({
  requestedModules,
  moduleName,
}: {
  requestedModules: ModuleKey[];
  moduleName?: string;
}) {
  const { user, landingRouteForUser } = useAuth();
  const toast = useToast();
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const label =
    moduleName ||
    requestedModules.map((m) => MODULE_META[m]?.label ?? m).join(" or ") ||
    "this module";

  const handleRequest = async () => {
    setSubmitting(true);
    try {
      await authApi.submitAccessRequest({
        requested_modules: requestedModules,
        reason: reason.trim() || `Requesting access to ${label}.`,
      });
      setSubmitted(true);
      toast.success("Access request sent", "An administrator can review and approve it in User Management.");
    } catch (err) {
      toast.error("Could not submit request", err instanceof Error ? err.message : "Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto flex min-h-[62dvh] max-w-xl flex-col items-center justify-center px-4 text-center">
      <div className="grid h-14 w-14 place-items-center rounded-2xl border border-warn/30 bg-warn/10 text-warn">
        <Lock className="h-6 w-6" />
      </div>
      <p className="mt-4 font-mono text-[11px] uppercase tracking-wider text-warn">
        Access Restricted
      </p>
      <h1 className="mt-1.5 text-xl font-semibold text-ink">
        You don&apos;t have permission to open {label}
      </h1>
      <p className="mt-2 text-xs leading-relaxed text-muted">
        Your current role is <strong className="text-ink">{user?.role_label}</strong>. CyberCraK enforces module permissions on both the interface and backend server to keep sensitive security tools protected.
      </p>

      {!submitted ? (
        <div className="mt-6 w-full rounded-xl border border-line bg-panel p-4 text-left">
          <label className="block text-[11px] font-medium text-ink">
            Need access? Send a request to your administrator
          </label>
          <textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            placeholder="Briefly explain why you need access to this module…"
            className="mt-2 w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
          />
          <div className="mt-3 flex flex-wrap items-center justify-end gap-2">
            <a href={landingRouteForUser(user)}>
              <Button variant="ghost">Return to My Workspace</Button>
            </a>
            <Button variant="primary" onClick={handleRequest} disabled={submitting}>
              <Send className="h-3.5 w-3.5" />
              {submitting ? "Sending…" : "Request Access"}
            </Button>
          </div>
        </div>
      ) : (
        <div className="mt-6 w-full rounded-xl border border-ok/30 bg-ok/10 p-4 text-xs text-ok">
          <div className="flex items-center justify-center gap-2 font-medium">
            <CheckCircle2 className="h-4 w-4" />
            Access request submitted for administrator review.
          </div>
        </div>
      )}
    </div>
  );
}

const REQUESTABLE_MODULES: ModuleKey[] = [
  "ip_intel",
  "email_security",
  "sms_intel",
  "caller_intel",
  "threat_correlation",
  "endpoint_security",
  "globe",
  "incidents",
  "reports",
];

export function NoAccessView() {
  const { user, refreshSession } = useAuth();
  const { requestLogout } = useSystemTransition();
  const toast = useToast();
  const [selected, setSelected] = useState<ModuleKey[]>(["endpoint_security", "incidents"]);
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [requests, setRequests] = useState<AccessRequest[]>([]);

  const loadMine = async () => {
    try {
      const res = await authApi.myAccessRequests();
      setRequests(res.requests);
    } catch {
      /* ignore */
    }
  };

  useEffect(() => {
    loadMine();
  }, []);

  if (!user) return <Navigate to="/login" replace />;
  if (user.modules.length > 0) return <Navigate to={user.modules.length === 1 ? MODULE_META[user.modules[0]].route : "/"} replace />;

  const toggle = (m: ModuleKey) => {
    setSelected((prev) => (prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]));
  };

  const submit = async () => {
    if (selected.length === 0) {
      toast.warning("Select at least one module", "Choose the security tools you need access to.");
      return;
    }
    setSubmitting(true);
    try {
      await authApi.submitAccessRequest({
        requested_modules: selected,
        reason: reason.trim() || "Requesting initial module assignment.",
      });
      setReason("");
      toast.success("Request sent", "An administrator will review your request.");
      await loadMine();
    } catch (err) {
      toast.error("Request failed", err instanceof Error ? err.message : "Could not submit request.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-dvh bg-canvas px-4 py-10">
      <div className="mx-auto max-w-3xl space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-line bg-panel p-6">
          <div className="flex items-start gap-4">
            <div className="grid h-12 w-12 shrink-0 place-items-center rounded-xl border border-cyan/30 bg-cyan/10 text-cyan">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <div>
              <p className="font-mono text-[11px] uppercase tracking-wider text-cyan">
                Awaiting Module Assignment
              </p>
              <h1 className="mt-1 text-xl font-semibold text-ink">
                Welcome, {user.full_name}
              </h1>
              <p className="mt-1 text-xs leading-relaxed text-muted">
                Your account ({user.username} · {user.role_label}) is active, but no security modules have been assigned to you yet. Request the modules you need below, and check back once an administrator approves them.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="ghost" onClick={() => refreshSession()}>
              Check Status
            </Button>
            <Button variant="ghost" onClick={requestLogout}>
              <LogOut className="h-3.5 w-3.5" />
              Sign Out
            </Button>
          </div>
        </div>

        <div className="rounded-2xl border border-line bg-panel p-6">
          <h2 className="text-sm font-semibold text-ink">Request Security Modules</h2>
          <p className="mt-1 text-xs text-muted">
            Select the tools that match your responsibilities.
          </p>
          <div className="mt-4 grid gap-2.5 sm:grid-cols-2">
            {REQUESTABLE_MODULES.map((m) => {
              const info = MODULE_META[m];
              const active = selected.includes(m);
              return (
                <button
                  key={m}
                  type="button"
                  onClick={() => toggle(m)}
                  className={`cursor-pointer rounded-xl border p-3 text-left transition ${
                    active
                      ? "border-cyan/60 bg-cyan/10"
                      : "border-line bg-surface/60 hover:border-line-strong"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-ink">{info.label}</span>
                    <span
                      className={`h-4 w-4 rounded border text-center text-[10px] leading-[14px] ${
                        active ? "border-cyan bg-cyan text-canvas" : "border-line-strong"
                      }`}
                    >
                      {active ? "✓" : ""}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] leading-snug text-muted">{info.shortDesc}</p>
                </button>
              );
            })}
          </div>

          <textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            placeholder="Optional note for your administrator (e.g., team or task)…"
            className="mt-4 w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
          />
          <div className="mt-3 flex justify-end">
            <Button variant="primary" onClick={submit} disabled={submitting}>
              <Send className="h-3.5 w-3.5" />
              {submitting ? "Submitting…" : "Submit Access Request"}
            </Button>
          </div>
        </div>

        {requests.length > 0 && (
          <div className="rounded-2xl border border-line bg-panel p-5">
            <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-muted">
              <Clock className="h-3.5 w-3.5 text-cyan" />
              Your Submitted Requests
            </h3>
            <div className="mt-3 space-y-2">
              {requests.map((r) => (
                <div
                  key={r.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-surface/50 px-3.5 py-2.5 text-xs"
                >
                  <div>
                    <div className="font-medium text-ink">
                      {r.requested_modules.map((m) => MODULE_META[m]?.label ?? m).join(", ")}
                    </div>
                    <div className="text-[11px] text-faint">
                      {r.id} · {new Date(r.created_at).toLocaleString()}
                    </div>
                  </div>
                  <span
                    className={`rounded-md px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      r.status === "APPROVED"
                        ? "bg-ok/15 text-ok"
                        : r.status === "DENIED"
                          ? "bg-crit/15 text-crit"
                          : "bg-warn/15 text-warn"
                    }`}
                  >
                    {r.status}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
