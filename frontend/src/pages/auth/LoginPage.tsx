import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  AlertCircle,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  ShieldCheck,
  UserCheck,
  UserPlus,
} from "lucide-react";
import { useAuth, getLandingRouteForUser } from "../../components/auth/AuthContext";
import { CyberTerminalBackdrop } from "../../components/motion/CyberTerminalBackdrop";
import { CyberKillHudEmblem, type HudMode } from "../../components/motion/CyberKillHudEmblem";
import { useSystemTransition } from "../../components/motion/SystemTransitionContext";
import { cn } from "../../lib/utils";

export function LoginPage() {
  const { login, bootstrapAdmin, bootstrapStatus, refreshBootstrap, user, loading } = useAuth();
  const { startBootSequence, phase } = useSystemTransition();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from;

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  // First-run Super Admin setup fields
  const [fullName, setFullName] = useState("");
  const [adminEmail, setAdminEmail] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [error, setError] = useState<string | null>(null);
  const [errorPulseKey, setErrorPulseKey] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [grantedCompress, setGrantedCompress] = useState(false);

  useEffect(() => {
    refreshBootstrap();
  }, [refreshBootstrap]);

  // Only auto-redirect already-authenticated users when no cinematic boot/shutdown is active
  useEffect(() => {
    if (!loading && user && phase === "idle" && !submitting && !grantedCompress) {
      const target = from && from !== "/login" ? from : getLandingRouteForUser(user);
      navigate(target, { replace: true });
    }
  }, [loading, user, phase, submitting, grantedCompress, from, navigate]);

  const isBootstrapMode = Boolean(bootstrapStatus?.bootstrap_required);

  const triggerError = (msg: string) => {
    setError(msg);
    setErrorPulseKey((k) => k + 1);
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting || grantedCompress) return;
    setError(null);
    if (!username.trim() || !password) {
      triggerError("Please enter your username (or email) and password.");
      return;
    }
    setSubmitting(true);
    try {
      // STRICT SECURITY: Never trigger boot animation until backend confirms credentials.
      const signedIn = await login(username.trim(), password, rememberMe);
      const target =
        signedIn.modules.length === 0
          ? "/no-access"
          : signedIn.modules.length === 1
            ? getLandingRouteForUser(signedIn)
            : from && from !== "/login"
              ? from
              : "/";

      setGrantedCompress(true);
      window.setTimeout(() => {
        startBootSequence(signedIn, target);
      }, 220);
    } catch (err) {
      setGrantedCompress(false);
      triggerError(
        err instanceof Error
          ? err.message
          : "Authentication failed. Please verify your credentials.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting || grantedCompress) return;
    setError(null);
    if (fullName.trim().length < 2) {
      triggerError("Please enter your full name.");
      return;
    }
    if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username.trim())) {
      triggerError(
        "Username must be 3–32 characters (letters, numbers, dot, underscore, hyphen).",
      );
      return;
    }
    if (password.length < 10) {
      triggerError("Administrator password must be at least 10 characters long.");
      return;
    }
    if (password !== confirmPassword) {
      triggerError("Passwords do not match.");
      return;
    }
    setSubmitting(true);
    try {
      const signedIn = await bootstrapAdmin({
        full_name: fullName.trim(),
        username: username.trim().toLowerCase(),
        email: adminEmail.trim().toLowerCase(),
        password,
      });
      setGrantedCompress(true);
      window.setTimeout(() => {
        startBootSequence(signedIn, "/");
      }, 220);
    } catch (err) {
      setGrantedCompress(false);
      triggerError(err instanceof Error ? err.message : "Could not complete initial setup.");
    } finally {
      setSubmitting(false);
    }
  };

  const hudMode: HudMode = grantedCompress
    ? "granted"
    : submitting
      ? "authenticating"
      : error
        ? "error"
        : "idle";

  const backdropTone = grantedCompress ? "granted" : error ? "error" : "default";

  return (
    <div className="relative flex min-h-dvh flex-col items-center justify-center overflow-hidden bg-[#03060d] px-4 py-10">
      <CyberTerminalBackdrop tone={backdropTone} />

      {/* Central Animated Holographic Reticle framing the access panel */}
      <div
        className="pointer-events-none fixed inset-0 z-[1] flex items-center justify-center overflow-hidden"
        aria-hidden="true"
      >
        <CyberKillHudEmblem
          key={`hud-${errorPulseKey}`}
          mode={hudMode}
          size={660}
          showCoordinates
          className="scale-[0.72] opacity-80 sm:scale-95 lg:scale-105"
        />
      </div>

      {/* Main Secure Access Terminal Card */}
      <div
        key={`panel-${errorPulseKey}`}
        className={cn(
          "relative z-10 w-full max-w-[430px]",
          error && !submitting && !grantedCompress && "ck-login-error-shake",
          grantedCompress && "ck-login-compress",
        )}
      >
        {/* Brand Header */}
        <div className="mb-5 flex flex-col items-center text-center">
          <div className="relative grid h-12 w-12 place-items-center rounded-xl border border-cyan/40 bg-[#081326]/90 text-cyan">
            <span className="pointer-events-none absolute -top-0.5 -left-0.5 h-2 w-2 border-t border-l border-cyan/70" />
            <span className="pointer-events-none absolute -right-0.5 -bottom-0.5 h-2 w-2 border-r border-b border-cyan/70" />
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="mt-3 text-xl font-semibold tracking-[0.14em] text-ink">
            CYBERCRAK
          </h1>
          <p className="mt-1 font-mono text-[10.5px] tracking-[0.2em] text-cyan/85">
            SECURE ACCESS TERMINAL
          </p>
        </div>

        {/* Access Frame */}
        <div
          className={cn(
            "relative overflow-hidden rounded-xl border bg-[#070f1d]/90 p-6 shadow-2xl transition-colors duration-300",
            error
              ? "border-crit/55"
              : grantedCompress
                ? "border-ok/55"
                : submitting
                  ? "border-cyan/60"
                  : "border-[#1d324c]",
          )}
        >
          {/* Minimal holographic corner ticks */}
          <span
            className={cn(
              "pointer-events-none absolute top-0 left-0 h-3.5 w-3.5 border-t border-l transition-colors",
              error ? "border-crit/80" : "border-cyan/60",
            )}
          />
          <span
            className={cn(
              "pointer-events-none absolute top-0 right-0 h-3.5 w-3.5 border-t border-r transition-colors",
              error ? "border-crit/80" : "border-cyan/60",
            )}
          />
          <span
            className={cn(
              "pointer-events-none absolute bottom-0 left-0 h-3.5 w-3.5 border-b border-l transition-colors",
              error ? "border-crit/80" : "border-cyan/60",
            )}
          />
          <span
            className={cn(
              "pointer-events-none absolute right-0 bottom-0 h-3.5 w-3.5 border-r border-b transition-colors",
              error ? "border-crit/80" : "border-cyan/60",
            )}
          />

          {/* Subtle authentication status readout */}
          <div className="mb-5 flex flex-col gap-1 border-b border-line/70 pb-3.5 font-mono text-[10px] tracking-[0.12em]">
            <div className="flex items-center justify-between gap-2 text-cyan/80">
              <span>SECURE CONNECTION ESTABLISHED</span>
              <span className="h-1.5 w-1.5 rounded-full bg-ok" aria-hidden="true" />
            </div>
            <div
              className={cn(
                "text-[10px]",
                error
                  ? "text-crit"
                  : grantedCompress
                    ? "text-ok"
                    : submitting
                      ? "text-cyan"
                      : "text-slate-400",
              )}
            >
              {error
                ? "AUTHENTICATION FAILED"
                : grantedCompress
                  ? "ACCESS GRANTED"
                  : submitting
                    ? "VERIFYING USER CREDENTIALS"
                    : isBootstrapMode
                      ? "INITIAL ADMINISTRATOR SETUP REQUIRED"
                      : "IDENTITY VERIFICATION REQUIRED"}
            </div>
          </div>

          {isBootstrapMode ? (
            <>
              <div className="mb-4 rounded-lg border border-cyan/30 bg-cyan/10 p-3 text-xs text-ink">
                <div className="flex items-center gap-2 font-semibold text-cyan">
                  <UserCheck className="h-4 w-4 shrink-0" />
                  First-Run Super Administrator Setup
                </div>
                <p className="mt-1 leading-relaxed text-muted">
                  No accounts exist yet. Create your initial Super Administrator account to unlock CyberCraK. Once created, this setup locks permanently.
                </p>
              </div>

              {error && (
                <div
                  role="alert"
                  className="mb-4 flex items-start gap-2 rounded-lg border border-crit/40 bg-crit/10 px-3 py-2 text-xs text-crit"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              <form onSubmit={handleBootstrap} className="space-y-3.5">
                <div>
                  <label className="mb-1 block text-xs font-medium text-ink">Full Name</label>
                  <input
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Morgan"
                    className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 text-sm text-ink placeholder:text-faint focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-ink">Admin Username</label>
                  <input
                    required
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="admin"
                    className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 text-sm text-ink placeholder:text-faint focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-ink">Admin Email</label>
                  <input
                    required
                    type="email"
                    autoComplete="email"
                    value={adminEmail}
                    onChange={(e) => setAdminEmail(e.target.value)}
                    placeholder="admin@organization.com"
                    className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 text-sm text-ink placeholder:text-faint focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-ink">
                    Password (minimum 10 characters)
                  </label>
                  <div className="relative">
                    <input
                      required
                      type={showPassword ? "text" : "password"}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Create a strong password"
                      className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 pr-10 text-sm text-ink placeholder:text-faint focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      className="absolute inset-y-0 right-0 flex cursor-pointer items-center px-3 text-faint transition hover:text-cyan"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-ink">Confirm Password</label>
                  <input
                    required
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter your password"
                    className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 text-sm text-ink placeholder:text-faint focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={submitting || grantedCompress}
                  className="ck-press mt-2 flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-cyan/50 bg-cyan/15 px-4 py-2.5 text-sm font-semibold text-cyan hover:bg-cyan/22 disabled:opacity-60"
                >
                  {submitting || grantedCompress ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Lock className="h-4 w-4" />
                  )}
                  {submitting || grantedCompress
                    ? "AUTHENTICATING..."
                    : "Create Super Administrator & Sign In"}
                </button>
              </form>
            </>
          ) : (
            <>
              {error && (
                <div
                  role="alert"
                  className="mb-4 flex items-start gap-2 rounded-lg border border-crit/40 bg-crit/10 px-3 py-2 text-xs text-crit"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              <form onSubmit={handleLogin} className="space-y-4">
                <div>
                  <label
                    htmlFor="ck-login-username"
                    className="mb-1.5 block text-xs font-medium text-ink"
                  >
                    Username or Email
                  </label>
                  <input
                    id="ck-login-username"
                    required
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="you@organization.com"
                    className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3.5 py-2.5 text-sm text-ink placeholder:text-faint focus:outline-none"
                  />
                </div>

                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <label htmlFor="ck-login-password" className="text-xs font-medium text-ink">
                      Password
                    </label>
                    <Link
                      to="/forgot-password"
                      className="text-[11px] font-medium text-cyan/90 transition hover:text-cyan hover:underline"
                    >
                      Forgot password?
                    </Link>
                  </div>
                  <div className="relative">
                    <input
                      id="ck-login-password"
                      required
                      type={showPassword ? "text" : "password"}
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter your password"
                      className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3.5 py-2.5 pr-10 text-sm text-ink placeholder:text-faint focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      className="absolute inset-y-0 right-0 flex cursor-pointer items-center px-3 text-faint transition hover:text-cyan"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>

                <label className="flex cursor-pointer items-center gap-2 text-xs text-muted select-none">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-line bg-surface accent-cyan"
                  />
                  Keep me signed in on this device
                </label>

                <button
                  type="submit"
                  disabled={submitting || grantedCompress}
                  className={cn(
                    "ck-press flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border px-4 py-2.5 font-mono text-xs font-semibold tracking-[0.14em] disabled:opacity-70",
                    grantedCompress
                      ? "border-ok/60 bg-ok/20 text-ok"
                      : "border-cyan/55 bg-cyan/15 text-cyan hover:border-cyan hover:bg-cyan/22",
                  )}
                >
                  {submitting || grantedCompress ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Lock className="h-3.5 w-3.5" />
                  )}
                  {grantedCompress
                    ? "ACCESS GRANTED"
                    : submitting
                      ? "AUTHENTICATING..."
                      : "SIGN IN"}
                </button>
              </form>

              <div className="mt-5 border-t border-line/70 pt-4 text-center text-xs text-muted">
                Need an account?{" "}
                <Link
                  to="/register"
                  className="inline-flex items-center gap-1 font-medium text-cyan/90 transition hover:text-cyan hover:underline"
                >
                  <UserPlus className="h-3.5 w-3.5" />
                  Create Account
                </Link>
              </div>
            </>
          )}
        </div>

        <p className="mt-5 text-center font-mono text-[10px] tracking-[0.06em] text-slate-500">
          Salted scrypt hashing · HttpOnly session · Role-based access control
        </p>
      </div>
    </div>
  );
}
