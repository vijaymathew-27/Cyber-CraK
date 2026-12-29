import { useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Mail,
  ShieldCheck,
} from "lucide-react";
import { authApi } from "../../services/authApi";
import { CyberTerminalBackdrop } from "../../components/motion/CyberTerminalBackdrop";
import { CyberKillHudEmblem } from "../../components/motion/CyberKillHudEmblem";

export function ForgotPasswordPage() {
  const [tab, setTab] = useState<"request" | "reset">("request");
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const handleRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setSubmitting(true);
    try {
      const res = await authApi.forgotPassword(email.trim());
      setInfo(
        res.smtp_configured
          ? res.message
          : `${res.message} Note: Email delivery (SMTP) is not configured on this server. Ask an administrator to generate a single-use reset token in User Management.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not process password reset request.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    if (newPassword.length < 8) {
      setError("New password must be at least 8 characters long.");
      return;
    }
    if (newPassword !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await authApi.resetPassword({ token: token.trim(), new_password: newPassword });
      setInfo(res.message);
      setToken("");
      setNewPassword("");
      setConfirm("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reset token is invalid or expired.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-dvh flex-col items-center justify-center overflow-hidden bg-[#03060d] px-4 py-10">
      <CyberTerminalBackdrop />
      <div
        className="pointer-events-none fixed inset-0 z-[1] flex items-center justify-center overflow-hidden"
        aria-hidden="true"
      >
        <CyberKillHudEmblem mode="idle" size={620} className="scale-[0.72] opacity-55 sm:scale-95" />
      </div>

      <div className="relative z-10 w-full max-w-[430px]">
        <div className="mb-5 flex flex-col items-center text-center">
          <div className="relative grid h-12 w-12 place-items-center rounded-xl border border-cyan/40 bg-[#081326]/90 text-cyan">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="mt-3 text-xl font-semibold tracking-[0.12em] text-ink">CYBERCRAK</h1>
          <p className="mt-1 font-mono text-[10.5px] tracking-[0.18em] text-cyan/80">
            CREDENTIAL RECOVERY
          </p>
          <p className="mt-1.5 text-xs text-muted">
            Use a single-use 15-minute reset token issued by email or your administrator.
          </p>
        </div>

        <div className="relative overflow-hidden rounded-xl border border-[#1d324c] bg-[#070f1d]/90 p-6 shadow-2xl">
          <span className="pointer-events-none absolute top-0 left-0 h-3 w-3 border-t border-l border-cyan/55" />
          <span className="pointer-events-none absolute top-0 right-0 h-3 w-3 border-t border-r border-cyan/55" />
          <span className="pointer-events-none absolute bottom-0 left-0 h-3 w-3 border-b border-l border-cyan/55" />
          <span className="pointer-events-none absolute right-0 bottom-0 h-3 w-3 border-r border-b border-cyan/55" />
          <div className="mb-5 grid grid-cols-2 gap-1 rounded-lg border border-line bg-[#040a14] p-1 text-xs font-medium">
            <button
              type="button"
              onClick={() => {
                setTab("request");
                setError(null);
                setInfo(null);
              }}
              className={`cursor-pointer rounded-md py-1.5 transition ${
                tab === "request" ? "bg-panel text-ink shadow" : "text-muted hover:text-ink"
              }`}
            >
              Request Reset
            </button>
            <button
              type="button"
              onClick={() => {
                setTab("reset");
                setError(null);
                setInfo(null);
              }}
              className={`cursor-pointer rounded-md py-1.5 transition ${
                tab === "reset" ? "bg-panel text-ink shadow" : "text-muted hover:text-ink"
              }`}
            >
              I Have a Token
            </button>
          </div>

          {error && (
            <div className="mb-4 flex items-start gap-2 rounded-lg border border-crit/35 bg-crit/10 px-3 py-2 text-xs text-crit">
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {info && (
            <div className="mb-4 flex items-start gap-2 rounded-lg border border-ok/35 bg-ok/10 px-3 py-2 text-xs text-ok">
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{info}</span>
            </div>
          )}

          {tab === "request" ? (
            <form onSubmit={handleRequest} className="space-y-4">
              <div>
                <label className="mb-1 block text-xs font-medium text-ink">Account Email</label>
                <input
                  required
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@organization.com"
                  className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-sm text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg bg-brand px-4 py-2.5 text-sm font-semibold text-on-brand transition hover:opacity-95 disabled:opacity-60"
              >
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Mail className="h-4 w-4" />}
                {submitting ? "Submitting…" : "Send Reset Instructions"}
              </button>
            </form>
          ) : (
            <form onSubmit={handleReset} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-xs font-medium text-ink">Single-Use Reset Token</label>
                <input
                  required
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Paste the token provided to you"
                  className="w-full rounded-lg border border-line bg-surface px-3 py-2 font-mono text-xs text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink">New Password (8+ characters)</label>
                <div className="relative">
                  <input
                    required
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Create a new password"
                    className="w-full rounded-lg border border-line bg-surface px-3 py-2 pr-10 text-sm text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    className="absolute inset-y-0 right-0 flex cursor-pointer items-center px-3 text-faint hover:text-ink"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink">Confirm New Password</label>
                <input
                  required
                  type={showPassword ? "text" : "password"}
                  autoComplete="new-password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="Re-enter your new password"
                  className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-sm text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg bg-brand px-4 py-2.5 text-sm font-semibold text-on-brand transition hover:opacity-95 disabled:opacity-60"
              >
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
                {submitting ? "Updating Password…" : "Update Password"}
              </button>
            </form>
          )}

          <div className="mt-5 border-t border-line pt-4 text-center text-xs text-muted">
            <Link to="/login" className="inline-flex items-center gap-1 font-medium text-cyan hover:underline">
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to Sign In
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
