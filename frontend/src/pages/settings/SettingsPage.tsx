import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  BellRing,
  KeyRound,
  Loader2,
  LogOut,
  Save,
  ServerCog,
  ShieldCheck,
  UserRound,
} from "lucide-react";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { Field, Input } from "../../components/ui/Field";
import { InfoTip } from "../../components/ui/InfoTip";
import { useToast } from "../../components/ui/Toast";
import { ThemeStudio } from "../../components/settings/ThemeStudio";
import { useAuth } from "../../components/auth/AuthContext";
import { api } from "../../services/intelligenceApi";
import { MODULE_META } from "../../services/authApi";
import { apiRequest } from "../../services/http";
import { cn } from "../../lib/utils";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";

interface NotificationPrefs {
  critical_alerts?: boolean;
  email_digest?: boolean;
  weekly_report?: boolean;
  escalation_sounds?: boolean;
  [key: string]: unknown;
}

function Toggle({
  checked,
  onChange,
  disabled,
  label,
  description,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  label: string;
  description: string;
}) {
  return (
    <label className="flex cursor-pointer items-start justify-between gap-4 rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
      <span>
        <span className="block text-xs font-medium text-ink">{label}</span>
        <span className="mt-0.5 block text-[10.5px] leading-relaxed text-muted">{description}</span>
      </span>
      <button
        type="button"
        role="switch"
        disabled={disabled}
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={cn(
          "relative mt-0.5 h-5 w-9 shrink-0 cursor-pointer rounded-full border transition-colors disabled:cursor-not-allowed disabled:opacity-50",
          checked ? "border-cyan/40 bg-cyan/30" : "border-line bg-raised",
        )}
      >
        <span
          className={cn(
            "absolute top-0.5 h-3.5 w-3.5 rounded-full transition-transform",
            checked ? "translate-x-4.5 bg-cyan" : "translate-x-0.5 bg-faint",
          )}
        />
      </button>
    </label>
  );
}

export function SettingsPage() {
  const { user, isReadOnly, logout } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();

  const [prefs, setPrefs] = useState({
    critical_alerts: true,
    email_digest: false,
    weekly_report: false,
    escalation_sounds: false,
  });
  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [health, setHealth] = useState<"unknown" | "live" | "offline">("unknown");

  useEffect(() => {
    let active = true;
    apiRequest<NotificationPrefs>("/notifications/preferences")
      .then((res) => {
        if (!active || !res) return;
        setPrefs({
          critical_alerts: res.critical_alerts ?? true,
          email_digest: res.email_digest ?? false,
          weekly_report: res.weekly_report ?? false,
          escalation_sounds: res.escalation_sounds ?? false,
        });
      })
      .catch(() => {
        /* keep defaults */
      });
    return () => {
      active = false;
    };
  }, []);

  const savePreferences = async () => {
    if (isReadOnly) return;
    setSaving(true);
    try {
      await apiRequest("/notifications/preferences", { method: "PUT", body: prefs });
      toast.success("Preferences saved", "Notification settings updated on the server.");
    } catch (err) {
      toast.error("Could not save preferences", err instanceof Error ? err.message : undefined);
    } finally {
      setSaving(false);
    }
  };

  const checkApi = async () => {
    setChecking(true);
    setHealth("unknown");
    try {
      await api.health();
      setHealth("live");
      toast.success("Backend reachable", "Health endpoint responded normally.");
    } catch {
      setHealth("offline");
      toast.warning("Backend unreachable", "Check your server connection.");
    } finally {
      setChecking(false);
    }
  };

  const handleSignOut = async () => {
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="System · Configuration"
        title="Settings"
        subtitle="Review your authenticated account, customize appearance and themes, manage notification routing, and verify backend connectivity."
        actions={
          !isReadOnly ? (
            <Button variant="primary" onClick={savePreferences} loading={saving}>
              <Save className="h-3.5 w-3.5" /> Save preferences
            </Button>
          ) : undefined
        }
      />

      <ThemeStudio />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <SectionCard
          title="Signed-in account"
          subtitle="Authenticated identity managed via CyberKill RBAC"
          icon={<UserRound className="h-3.5 w-3.5" />}
        >
          <div className="space-y-3">
            <Field label="Full name" htmlFor="settings-name">
              <Input id="settings-name" value={user?.full_name ?? ""} readOnly />
            </Field>
            <Field label="Username" htmlFor="settings-username">
              <Input id="settings-username" value={user?.username ?? ""} readOnly className="font-mono text-xs" />
            </Field>
            <Field label="Email address" htmlFor="settings-email">
              <Input id="settings-email" value={user?.email ?? ""} readOnly />
            </Field>
            <Field label="Assigned role" htmlFor="settings-role">
              <Input id="settings-role" value={user?.role_label ?? ""} readOnly />
            </Field>
            <div className="rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
              <div className="mb-1.5 flex items-center gap-1.5 text-[10.5px] font-medium text-muted">
                Assigned modules
                <InfoTip text="Only an administrator can change your role or assigned modules in User Management." />
              </div>
              <div className="flex flex-wrap gap-1">
                {(user?.modules ?? []).length === 0 ? (
                  <span className="text-[11px] text-faint">None assigned</span>
                ) : (
                  (user?.modules ?? []).map((m) => (
                    <span
                      key={m}
                      className="rounded border border-cyan/30 bg-cyan/10 px-2 py-0.5 text-[10px] text-cyan"
                    >
                      {MODULE_META[m]?.label ?? m}
                    </span>
                  ))
                )}
              </div>
            </div>
          </div>
        </SectionCard>

        <SectionCard
          title="Notification routing"
          subtitle="Saved to the CyberKill server"
          icon={<BellRing className="h-3.5 w-3.5" />}
        >
          <div className="space-y-2">
            <Toggle
              checked={prefs.critical_alerts}
              disabled={isReadOnly}
              onChange={(v) => setPrefs((p) => ({ ...p, critical_alerts: v }))}
              label="Critical alert notifications"
              description="Show immediate in-app alerts when high-severity incidents are recorded."
            />
            <Toggle
              checked={prefs.email_digest}
              disabled={isReadOnly}
              onChange={(v) => setPrefs((p) => ({ ...p, email_digest: v }))}
              label="Daily email digest"
              description="Requires SMTP email configuration on the server to send messages."
            />
            <Toggle
              checked={prefs.weekly_report}
              disabled={isReadOnly}
              onChange={(v) => setPrefs((p) => ({ ...p, weekly_report: v }))}
              label="Weekly summary report"
              description="Include a weekly summary snapshot when email delivery is configured."
            />
            <Toggle
              checked={prefs.escalation_sounds}
              disabled={isReadOnly}
              onChange={(v) => setPrefs((p) => ({ ...p, escalation_sounds: v }))}
              label="Escalation cues"
              description="Enable visual/audio cues when an alert escalates to CRITICAL."
            />
            {isReadOnly && (
              <p className="pt-1 text-[10.5px] text-faint">
                Read-only viewers can inspect preferences but cannot modify them.
              </p>
            )}
          </div>
        </SectionCard>

        <SectionCard
          title="Backend connection"
          subtitle="CyberKill unified Node.js / Express API"
          icon={<ServerCog className="h-3.5 w-3.5" />}
        >
          <div className="space-y-3">
            <Field label="API base URL" htmlFor="settings-api">
              <Input id="settings-api" value={API_BASE} readOnly className="font-mono text-[11px]" />
            </Field>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
              <div>
                <p className="text-[9.5px] tracking-wide text-faint uppercase">Connection status</p>
                <Badge tone={health === "live" ? "ok" : health === "offline" ? "warn" : "muted"} dot>
                  {health === "live" ? "Reachable" : health === "offline" ? "Unreachable" : "Not checked"}
                </Badge>
              </div>
              <Button variant="secondary" size="sm" onClick={checkApi} disabled={checking}>
                {checking ? <Loader2 className="h-3 w-3 animate-spin" /> : <ServerCog className="h-3 w-3" />}
                Test connection
              </Button>
            </div>
            <p className="text-[10.5px] leading-relaxed text-faint">
              Unconfigured external intelligence APIs are never fabricated in Live Mode. Review integration availability on the Dashboard or Integrations page.
            </p>
          </div>
        </SectionCard>

        <SectionCard
          title="Security & session"
          subtitle="Active session protections"
          icon={<KeyRound className="h-3.5 w-3.5" />}
        >
          <div className="space-y-2">
            <div className="flex items-center justify-between rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
              <div>
                <p className="text-xs text-ink">Password hashing</p>
                <p className="text-[10px] text-faint">Salted scrypt with timing-safe verification</p>
              </div>
              <Badge tone="ok">Active</Badge>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
              <div>
                <p className="text-xs text-ink">Session storage</p>
                <p className="text-[10px] text-faint">HttpOnly cookie + in-memory bearer token</p>
              </div>
              <Badge tone="ok">Protected</Badge>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-line bg-canvas/40 px-3 py-2.5">
              <div>
                <p className="text-xs text-ink">Audit trail</p>
                <p className="text-[10px] text-faint">Login, permission, and report events recorded</p>
              </div>
              <Badge tone="ok">Active</Badge>
            </div>
            <div className="flex items-center gap-2 rounded-lg border border-line bg-canvas/40 px-3 py-2 text-[10.5px] text-muted">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-cyan" />
              Last sign-in: {user?.last_login_at ? new Date(user.last_login_at).toLocaleString() : "Active session"}
            </div>
            <Button variant="danger" className="mt-1 w-full" onClick={handleSignOut}>
              <LogOut className="h-3.5 w-3.5" />
              Sign out of this session
            </Button>
          </div>
        </SectionCard>
      </div>
    </div>
  );
}
