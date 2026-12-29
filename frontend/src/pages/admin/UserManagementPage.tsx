import { useEffect, useState } from "react";
import {
  CheckCircle2,
  ClipboardList,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Shield,
  UserCheck,
  UserPlus,
  Users,
  UserX,
  X,
  XCircle,
} from "lucide-react";
import {
  authApi,
  MODULE_META,
  ROLE_META,
  type AccessRequest,
  type AuditEntry,
  type AuthUser,
  type ModuleKey,
  type RoleKey,
} from "../../services/authApi";
import { useAuth } from "../../components/auth/AuthContext";
import { useToast } from "../../components/ui/Toast";
import { Button } from "../../components/ui/Button";
import { InfoTip } from "../../components/ui/InfoTip";

type Tab = "users" | "requests" | "audit";

export function UserManagementPage() {
  const { user: currentUser, isReadOnly } = useAuth();
  const toast = useToast();

  const [tab, setTab] = useState<Tab>("users");
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [requests, setRequests] = useState<AccessRequest[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [rolesMeta, setRolesMeta] = useState<
    { key: RoleKey; label: string; default_modules: ModuleKey[] }[]
  >([]);
  const [allModules, setAllModules] = useState<ModuleKey[]>([]);
  const [loading, setLoading] = useState(true);

  const [createOpen, setCreateOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<AuthUser | null>(null);
  const [resetResult, setResetResult] = useState<{
    username: string;
    token: string;
    expires_at: string;
  } | null>(null);

  // Create form state
  const [newFullName, setNewFullName] = useState("");
  const [newUsername, setNewUsername] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<RoleKey>("ENDPOINT_ANALYST");
  const [newModules, setNewModules] = useState<ModuleKey[]>(["endpoint_security", "incidents"]);

  // Edit form state
  const [editRole, setEditRole] = useState<RoleKey>("STANDARD_USER");
  const [editModules, setEditModules] = useState<ModuleKey[]>([]);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [meta, u, r, a] = await Promise.all([
        authApi.admin.meta(),
        authApi.admin.users(),
        authApi.admin.accessRequests(),
        authApi.admin.audit(120),
      ]);
      setRolesMeta(meta.roles);
      setAllModules(meta.modules);
      setUsers(u.users);
      setRequests(r.requests);
      setAuditLogs(a.logs);
    } catch (err) {
      toast.error("Failed to load user management data", err instanceof Error ? err.message : undefined);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleRoleChangeForCreate = (role: RoleKey) => {
    setNewRole(role);
    const meta = rolesMeta.find((r) => r.key === role);
    if (meta) setNewModules([...meta.default_modules]);
  };

  const toggleIn = (list: ModuleKey[], mod: ModuleKey): ModuleKey[] =>
    list.includes(mod) ? list.filter((m) => m !== mod) : [...list, mod];

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await authApi.admin.createUser({
        full_name: newFullName.trim(),
        username: newUsername.trim().toLowerCase(),
        email: newEmail.trim().toLowerCase(),
        password: newPassword,
        role: newRole,
        modules: newModules,
      });
      toast.success("User created", `${newUsername} has been added with role ${ROLE_META[newRole].label}.`);
      setCreateOpen(false);
      setNewFullName("");
      setNewUsername("");
      setNewEmail("");
      setNewPassword("");
      await loadAll();
    } catch (err) {
      toast.error("Could not create user", err instanceof Error ? err.message : undefined);
    }
  };

  const openEdit = (u: AuthUser) => {
    setEditingUser(u);
    setEditRole(u.role);
    setEditModules([...u.modules]);
  };

  const handleSaveEdit = async () => {
    if (!editingUser) return;
    try {
      await authApi.admin.updateUser(editingUser.id, {
        role: editRole,
        modules: editModules,
      });
      toast.success("Permissions updated", `${editingUser.username} updated successfully.`);
      setEditingUser(null);
      await loadAll();
    } catch (err) {
      toast.error("Update failed", err instanceof Error ? err.message : undefined);
    }
  };

  const handleToggleActive = async (u: AuthUser) => {
    try {
      await authApi.admin.updateUser(u.id, { is_active: !u.is_active });
      toast.success(
        u.is_active ? "Account disabled" : "Account enabled",
        u.is_active ? `${u.username}'s active sessions were revoked.` : `${u.username} can sign in again.`,
      );
      await loadAll();
    } catch (err) {
      toast.error("Could not change status", err instanceof Error ? err.message : undefined);
    }
  };

  const handleIssueResetToken = async (u: AuthUser) => {
    try {
      const res = await authApi.admin.issueResetToken(u.id);
      setResetResult({
        username: res.username,
        token: res.reset_token,
        expires_at: res.expires_at,
      });
      toast.success("Reset token issued", "Expires in 15 minutes and can only be used once.");
    } catch (err) {
      toast.error("Could not generate reset token", err instanceof Error ? err.message : undefined);
    }
  };

  const handleReviewRequest = async (reqId: string, status: "APPROVED" | "DENIED") => {
    try {
      await authApi.admin.reviewAccessRequest(reqId, status);
      toast.success(
        status === "APPROVED" ? "Access approved" : "Access denied",
        status === "APPROVED" ? "Requested modules were granted to the user." : "The request was marked denied.",
      );
      await loadAll();
    } catch (err) {
      toast.error("Action failed", err instanceof Error ? err.message : undefined);
    }
  };

  const pendingCount = requests.filter((r) => r.status === "PENDING").length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-ink">
            <Users className="h-5 w-5 text-cyan" />
            User Management
            <InfoTip text="Control who can access CyberKill, assign specific security modules, review access requests, and issue single-use password reset tokens without viewing user passwords." />
          </h1>
          <p className="mt-1 text-xs text-muted">
            Manage user accounts, role-based permissions, access requests, and security audit logs.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="ghost" onClick={loadAll} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          {!isReadOnly && (
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              <UserPlus className="h-3.5 w-3.5" />
              Create User
            </Button>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-1 rounded-xl border border-line bg-panel p-1 text-xs font-medium w-fit">
        <button
          type="button"
          onClick={() => setTab("users")}
          className={`flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-1.5 transition ${
            tab === "users" ? "bg-cyan/15 text-cyan" : "text-muted hover:text-ink"
          }`}
        >
          <Shield className="h-3.5 w-3.5" />
          Users ({users.length})
        </button>
        <button
          type="button"
          onClick={() => setTab("requests")}
          className={`flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-1.5 transition ${
            tab === "requests" ? "bg-cyan/15 text-cyan" : "text-muted hover:text-ink"
          }`}
        >
          <ClipboardList className="h-3.5 w-3.5" />
          Access Requests
          {pendingCount > 0 && (
            <span className="rounded bg-warn/20 px-1.5 py-0.5 font-mono text-[10px] text-warn">
              {pendingCount}
            </span>
          )}
        </button>
        <button
          type="button"
          onClick={() => setTab("audit")}
          className={`flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-1.5 transition ${
            tab === "audit" ? "bg-cyan/15 text-cyan" : "text-muted hover:text-ink"
          }`}
        >
          <CheckCircle2 className="h-3.5 w-3.5" />
          Account Activity Logs
        </button>
      </div>

      {/* Generated reset token banner */}
      {resetResult && (
        <div className="rounded-xl border border-cyan/40 bg-cyan/10 p-4 text-xs">
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="font-semibold text-cyan">
                Single-Use Reset Token for {resetResult.username}
              </div>
              <p className="mt-0.5 text-muted">
                Share securely with the user to paste on the Reset Password page. Expires at{" "}
                {new Date(resetResult.expires_at).toLocaleTimeString()}.
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <code className="rounded-md border border-line bg-canvas px-2.5 py-1 font-mono text-xs text-ink">
                  {resetResult.token}
                </code>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(resetResult.token);
                    toast.info("Token copied to clipboard");
                  }}
                  className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-line bg-panel px-2 py-1 text-[11px] font-medium text-ink hover:border-cyan"
                >
                  <Copy className="h-3 w-3" />
                  Copy
                </button>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setResetResult(null)}
              className="cursor-pointer rounded p-1 text-faint hover:text-ink"
              aria-label="Dismiss token notice"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {/* Users tab */}
      {tab === "users" && (
        <div className="overflow-hidden rounded-xl border border-line bg-panel">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-line bg-surface/60 text-[10.5px] uppercase tracking-wider text-faint">
                <tr>
                  <th className="px-4 py-3">User</th>
                  <th className="px-4 py-3">Role</th>
                  <th className="px-4 py-3">Assigned Modules</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Last Login</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {users.map((u) => {
                  const protectedTarget = u.role === "SUPER_ADMIN" && currentUser?.role !== "SUPER_ADMIN";
                  return (
                    <tr key={u.id} className="hover:bg-ink/[0.02]">
                      <td className="px-4 py-3">
                        <div className="font-semibold text-ink">{u.full_name}</div>
                        <div className="text-[11px] text-faint">
                          {u.username} · {u.email}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <span className="rounded bg-cyan/10 px-2 py-0.5 text-[11px] font-medium text-cyan">
                          {u.role_label}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        {u.modules.length === 0 ? (
                          <span className="text-[11px] text-faint">None assigned</span>
                        ) : (
                          <div className="flex max-w-xs flex-wrap gap-1">
                            {u.modules.slice(0, 4).map((m) => (
                              <span
                                key={m}
                                className="rounded border border-line bg-surface px-1.5 py-0.5 text-[10px] text-muted"
                              >
                                {MODULE_META[m]?.label ?? m}
                              </span>
                            ))}
                            {u.modules.length > 4 && (
                              <span className="rounded bg-surface px-1.5 py-0.5 text-[10px] text-faint">
                                +{u.modules.length - 4} more
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            u.is_active ? "bg-ok/15 text-ok" : "bg-crit/15 text-crit"
                          }`}
                        >
                          {u.is_active ? "ACTIVE" : "DISABLED"}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-[11px] text-faint">
                        {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "Never"}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isReadOnly || protectedTarget}
                            onClick={() => openEdit(u)}
                            className="cursor-pointer rounded-md border border-line bg-surface px-2.5 py-1 text-[11px] font-medium text-ink hover:border-cyan disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            Edit Access
                          </button>
                          <button
                            type="button"
                            disabled={isReadOnly || protectedTarget}
                            onClick={() => handleIssueResetToken(u)}
                            title="Generate single-use 15-minute password reset token"
                            className="cursor-pointer rounded-md border border-line bg-surface p-1.5 text-muted hover:border-cyan hover:text-cyan disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={isReadOnly || protectedTarget || u.id === currentUser?.id}
                            onClick={() => handleToggleActive(u)}
                            title={u.is_active ? "Disable account" : "Enable account"}
                            className="cursor-pointer rounded-md border border-line bg-surface p-1.5 text-muted hover:border-crit hover:text-crit disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            {u.is_active ? <UserX className="h-3.5 w-3.5" /> : <UserCheck className="h-3.5 w-3.5" />}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Access Requests tab */}
      {tab === "requests" && (
        <div className="space-y-2.5">
          {requests.length === 0 ? (
            <div className="rounded-xl border border-dashed border-line bg-panel p-8 text-center text-xs text-faint">
              No access requests submitted yet.
            </div>
          ) : (
            requests.map((r) => (
              <div
                key={r.id}
                className="flex flex-wrap items-start justify-between gap-4 rounded-xl border border-line bg-panel p-4"
              >
                <div className="space-y-1 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-ink">{r.full_name}</span>
                    <span className="text-faint">({r.username})</span>
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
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
                  <div className="flex flex-wrap gap-1 pt-1">
                    {r.requested_modules.map((m) => (
                      <span
                        key={m}
                        className="rounded border border-cyan/30 bg-cyan/10 px-2 py-0.5 text-[10.5px] text-cyan"
                      >
                        {MODULE_META[m]?.label ?? m}
                      </span>
                    ))}
                  </div>
                  <p className="pt-1 text-[11px] text-muted">{r.reason}</p>
                  <p className="text-[10px] text-faint">
                    {r.id} · {new Date(r.created_at).toLocaleString()}
                    {r.reviewed_by ? ` · Reviewed by ${r.reviewed_by}` : ""}
                  </p>
                </div>

                {r.status === "PENDING" && !isReadOnly && (
                  <div className="flex items-center gap-2">
                    <Button variant="primary" onClick={() => handleReviewRequest(r.id, "APPROVED")}>
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Approve
                    </Button>
                    <Button variant="ghost" onClick={() => handleReviewRequest(r.id, "DENIED")}>
                      <XCircle className="h-3.5 w-3.5" />
                      Deny
                    </Button>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {/* Audit logs tab */}
      {tab === "audit" && (
        <div className="overflow-hidden rounded-xl border border-line bg-panel">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-line bg-surface/60 text-[10.5px] uppercase tracking-wider text-faint">
                <tr>
                  <th className="px-4 py-2.5">Timestamp</th>
                  <th className="px-4 py-2.5">Action</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">Resource</th>
                  <th className="px-4 py-2.5">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {auditLogs.map((log, i) => (
                  <tr key={log.id ?? i}>
                    <td className="whitespace-nowrap px-4 py-2 font-mono text-[10.5px] text-faint">
                      {log.timestamp || log.created_at
                        ? new Date(String(log.timestamp || log.created_at)).toLocaleString()
                        : "—"}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2 font-medium text-ink">{log.action}</td>
                    <td className="px-4 py-2 text-muted">{log.actor || "system"}</td>
                    <td className="px-4 py-2 text-muted">{log.resource || "—"}</td>
                    <td className="px-4 py-2 text-[11px] text-faint">{log.details || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Create User Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-canvas/80 p-4 backdrop-blur-sm">
          <form
            onSubmit={handleCreateUser}
            className="max-h-[90dvh] w-full max-w-lg overflow-y-auto rounded-2xl border border-line-strong bg-panel p-6 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-base font-semibold text-ink">
                <Plus className="h-4 w-4 text-cyan" />
                Create User Account
              </h2>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="cursor-pointer rounded p-1 text-faint hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-ink">Full Name</label>
                <input
                  required
                  value={newFullName}
                  onChange={(e) => setNewFullName(e.target.value)}
                  className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink">Username</label>
                <input
                  required
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink">Email</label>
                <input
                  required
                  type="email"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-ink">Initial Password (8+)</label>
                <input
                  required
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
                />
              </div>
            </div>

            <div className="mt-4">
              <label className="mb-1 block text-xs font-medium text-ink">Role</label>
              <select
                value={newRole}
                onChange={(e) => handleRoleChangeForCreate(e.target.value as RoleKey)}
                className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
              >
                {rolesMeta
                  .filter((r) => r.key !== "SUPER_ADMIN" || currentUser?.role === "SUPER_ADMIN")
                  .map((r) => (
                    <option key={r.key} value={r.key}>
                      {r.label}
                    </option>
                  ))}
              </select>
              <p className="mt-1 text-[11px] text-faint">{ROLE_META[newRole]?.description}</p>
            </div>

            <div className="mt-4">
              <label className="mb-1.5 block text-xs font-medium text-ink">Module Permissions</label>
              <div className="grid grid-cols-2 gap-1.5">
                {allModules.map((mod) => {
                  const active = newRole === "SUPER_ADMIN" || newModules.includes(mod);
                  return (
                    <button
                      key={mod}
                      type="button"
                      disabled={newRole === "SUPER_ADMIN"}
                      onClick={() => setNewModules((prev) => toggleIn(prev, mod))}
                      className={`cursor-pointer rounded-lg border px-2.5 py-1.5 text-left text-[11px] transition ${
                        active
                          ? "border-cyan/50 bg-cyan/10 text-cyan"
                          : "border-line bg-surface text-muted hover:text-ink"
                      }`}
                    >
                      {active ? "✓ " : ""}
                      {MODULE_META[mod]?.label ?? mod}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <Button variant="ghost" type="button" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" type="submit">
                Create User
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* Edit User Access Modal */}
      {editingUser && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-canvas/80 p-4 backdrop-blur-sm">
          <div className="max-h-[90dvh] w-full max-w-lg overflow-y-auto rounded-2xl border border-line-strong bg-panel p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-base font-semibold text-ink">
                  Edit Access · {editingUser.full_name}
                </h2>
                <p className="text-[11px] text-faint">@{editingUser.username}</p>
              </div>
              <button
                type="button"
                onClick={() => setEditingUser(null)}
                className="cursor-pointer rounded p-1 text-faint hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4">
              <label className="mb-1 block text-xs font-medium text-ink">Role</label>
              <select
                value={editRole}
                onChange={(e) => setEditRole(e.target.value as RoleKey)}
                className="w-full rounded-lg border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
              >
                {rolesMeta
                  .filter((r) => r.key !== "SUPER_ADMIN" || currentUser?.role === "SUPER_ADMIN")
                  .map((r) => (
                    <option key={r.key} value={r.key}>
                      {r.label}
                    </option>
                  ))}
              </select>
            </div>

            <div className="mt-4">
              <label className="mb-1.5 block text-xs font-medium text-ink">
                Assigned Modules
              </label>
              <div className="grid grid-cols-2 gap-1.5">
                {allModules.map((mod) => {
                  const active = editRole === "SUPER_ADMIN" || editModules.includes(mod);
                  return (
                    <button
                      key={mod}
                      type="button"
                      disabled={editRole === "SUPER_ADMIN"}
                      onClick={() => setEditModules((prev) => toggleIn(prev, mod))}
                      className={`cursor-pointer rounded-lg border px-2.5 py-1.5 text-left text-[11px] transition ${
                        active
                          ? "border-cyan/50 bg-cyan/10 text-cyan"
                          : "border-line bg-surface text-muted hover:text-ink"
                      }`}
                    >
                      {active ? "✓ " : ""}
                      {MODULE_META[mod]?.label ?? mod}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setEditingUser(null)}>
                Cancel
              </Button>
              <Button variant="primary" onClick={handleSaveEdit}>
                Save Permissions
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
