import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertCircle, ArrowLeft, Eye, EyeOff, Loader2, ShieldCheck, UserPlus } from "lucide-react";
import { useAuth } from "../../components/auth/AuthContext";
import { CyberTerminalBackdrop } from "../../components/motion/CyberTerminalBackdrop";
import { CyberKillHudEmblem } from "../../components/motion/CyberKillHudEmblem";

export function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (fullName.trim().length < 2) {
      setError("Please enter your full name.");
      return;
    }
    if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username.trim())) {
      setError("Username must be 3–32 characters (letters, numbers, dot, underscore, hyphen).");
      return;
    }
    if (password.length < 8) {
      setError("Password must be at least 8 characters long.");
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    setSubmitting(true);
    try {
      await register({
        full_name: fullName.trim(),
        username: username.trim().toLowerCase(),
        email: email.trim().toLowerCase(),
        password,
      });
      navigate("/no-access", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create account.");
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
          <h1 className="mt-3 text-xl font-semibold tracking-[0.12em] text-ink">CYBERKILL</h1>
          <p className="mt-1 font-mono text-[10.5px] tracking-[0.18em] text-cyan/80">
            CREATE ACCOUNT
          </p>
          <p className="mt-1.5 text-xs text-muted">
            New accounts start as Standard User until an administrator assigns modules.
          </p>
        </div>

        <div className="relative overflow-hidden rounded-xl border border-[#1d324c] bg-[#070f1d]/90 p-6 shadow-2xl">
          <span className="pointer-events-none absolute top-0 left-0 h-3 w-3 border-t border-l border-cyan/55" />
          <span className="pointer-events-none absolute top-0 right-0 h-3 w-3 border-t border-r border-cyan/55" />
          <span className="pointer-events-none absolute bottom-0 left-0 h-3 w-3 border-b border-l border-cyan/55" />
          <span className="pointer-events-none absolute right-0 bottom-0 h-3 w-3 border-r border-b border-cyan/55" />

          {error && (
            <div role="alert" className="mb-4 flex items-start gap-2 rounded-lg border border-crit/35 bg-crit/10 px-3 py-2 text-xs text-crit">
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-3.5">
            <div>
              <label className="mb-1 block text-xs font-medium text-ink">Full Name</label>
              <input
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Jordan Taylor"
                className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 text-sm text-ink placeholder:text-faint focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink">Username</label>
              <input
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="jordan.taylor"
                className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 text-sm text-ink placeholder:text-faint focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink">Email Address</label>
              <input
                required
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="jordan@organization.com"
                className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 text-sm text-ink placeholder:text-faint focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-ink">
                Password (8+ characters)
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
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Repeat your password"
                className="ck-terminal-input w-full rounded-lg border border-line bg-[#040a14]/90 px-3 py-2 text-sm text-ink placeholder:text-faint focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="ck-press mt-2 flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border border-cyan/55 bg-cyan/15 px-4 py-2.5 font-mono text-xs font-semibold tracking-[0.12em] text-cyan hover:border-cyan hover:bg-cyan/22 disabled:opacity-60"
            >
              {submitting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <UserPlus className="h-3.5 w-3.5" />}
              {submitting ? "CREATING ACCOUNT..." : "CREATE ACCOUNT"}
            </button>
          </form>

          <div className="mt-5 border-t border-line/70 pt-4 text-center text-xs text-muted">
            <Link to="/login" className="inline-flex items-center gap-1 font-medium text-cyan/90 hover:text-cyan hover:underline">
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to Sign In
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
