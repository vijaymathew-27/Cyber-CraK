const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";

// Strictly in-memory session token storage (never stored in localStorage or sessionStorage).
// Paired with HttpOnly session cookie for reload persistence.
let inMemoryAccessToken: string | null = null;

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token && token.trim() ? token.trim() : null;
}

export function buildAuthHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = {
    "X-Requested-With": "CyberCraK",
    ...(extra ?? {}),
  };
  if (inMemoryAccessToken) {
    headers["Authorization"] = `Bearer ${inMemoryAccessToken}`;
  }
  return headers;
}

export function withStreamToken(url: string): string {
  if (!inMemoryAccessToken) return url;
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}stream_token=${encodeURIComponent(inMemoryAccessToken)}`;
}

export type RoleKey =
  | "SUPER_ADMIN"
  | "SECURITY_ADMIN"
  | "ENDPOINT_ANALYST"
  | "THREAT_ANALYST"
  | "STANDARD_USER"
  | "READ_ONLY_VIEWER";

export type ModuleKey =
  | "ip_intel"
  | "email_security"
  | "sms_intel"
  | "caller_intel"
  | "threat_correlation"
  | "endpoint_security"
  | "globe"
  | "incidents"
  | "reports"
  | "user_management"
  | "settings";

export const MODULE_META: Record<
  ModuleKey,
  { label: string; shortDesc: string; route: string; group: string }
> = {
  ip_intel: {
    label: "IP Intelligence",
    shortDesc: "Check whether an IP address is linked to spam, VPNs, or malicious activity.",
    route: "/ip",
    group: "Threat Intelligence",
  },
  email_security: {
    label: "Email Security",
    shortDesc: "Analyze suspicious emails, phishing links, and sender spoofing checks.",
    route: "/email",
    group: "Threat Intelligence",
  },
  sms_intel: {
    label: "SMS Intelligence",
    shortDesc: "Detect scam text messages, fake bank alerts, and suspicious links.",
    route: "/sms",
    group: "Threat Intelligence",
  },
  caller_intel: {
    label: "Caller Intelligence",
    shortDesc: "Look up phone number reputation and report suspected scam callers.",
    route: "/callers",
    group: "Threat Intelligence",
  },
  threat_correlation: {
    label: "Threat Correlation",
    shortDesc: "Connect related clues across emails, SMS, IPs, websites, and devices.",
    route: "/threat-correlation",
    group: "Threat Intelligence",
  },
  endpoint_security: {
    label: "Endpoint Security",
    shortDesc: "Monitor computers and devices for risk, vulnerabilities, and compliance.",
    route: "/esm",
    group: "Endpoint Security",
  },
  globe: {
    label: "Global Threat Globe",
    shortDesc: "Explore an interactive 3D world map showing approximate threat origins.",
    route: "/globe",
    group: "Visualization",
  },
  incidents: {
    label: "Incident Management",
    shortDesc: "Track, investigate, and resolve active security alerts and incidents.",
    route: "/incidents",
    group: "Operations",
  },
  reports: {
    label: "Reports",
    shortDesc: "Generate factual security summaries and export real record counts.",
    route: "/reports",
    group: "Operations",
  },
  user_management: {
    label: "User Management",
    shortDesc: "Create accounts, assign roles and modules, and review access requests.",
    route: "/admin/users",
    group: "Administration",
  },
  settings: {
    label: "Settings",
    shortDesc: "Configure platform preferences, integrations, and notification rules.",
    route: "/settings",
    group: "Administration",
  },
};

export const ROLE_META: Record<RoleKey, { label: string; description: string }> = {
  SUPER_ADMIN: {
    label: "Super Administrator",
    description: "Full platform access, including managing other administrators.",
  },
  SECURITY_ADMIN: {
    label: "Security Administrator",
    description: "Manages security operations, modules, and standard user accounts.",
  },
  ENDPOINT_ANALYST: {
    label: "Endpoint Security Analyst",
    description: "Focused on device monitoring, vulnerabilities, compliance, and incidents.",
  },
  THREAT_ANALYST: {
    label: "Threat Intelligence Analyst",
    description: "Investigates IPs, emails, SMS, callers, correlations, and the 3D globe.",
  },
  STANDARD_USER: {
    label: "Standard User",
    description: "Can access only the specific modules explicitly assigned by an administrator.",
  },
  READ_ONLY_VIEWER: {
    label: "Read-Only Viewer",
    description: "Can view assigned modules without modifying records or triggering actions.",
  },
};

export interface AuthUser {
  id: string;
  full_name: string;
  username: string;
  email: string;
  role: RoleKey;
  role_label: string;
  modules: ModuleKey[];
  is_active: boolean;
  is_verified: boolean;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
  is_read_only: boolean;
  is_admin: boolean;
}

export interface BootstrapStatus {
  bootstrap_required: boolean;
  total_users: number;
  smtp_configured: boolean;
}

export interface AccessRequest {
  id: string;
  user_id: string;
  username: string;
  email: string;
  full_name: string;
  requested_modules: ModuleKey[];
  reason: string;
  status: "PENDING" | "APPROVED" | "DENIED";
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_at: string;
}

export interface DashboardSummary {
  user: AuthUser;
  has_any_module: boolean;
  data_state: "LIVE_DATA" | "NO_DATA_AVAILABLE";
  last_updated_at: string;
  metrics: {
    open_incidents: number | null;
    high_risk_alerts: number | null;
    ip_checks: number | null;
    email_checks: number | null;
    sms_checks: number | null;
    caller_reports: number | null;
    unread_notifications: number;
    threat_events: number;
  };
  recent_alerts: {
    id: string;
    title: string;
    body?: string;
    severity?: string;
    is_read?: boolean;
    created_at: string;
  }[];
  recent_activity: {
    id?: string;
    action: string;
    resource?: string;
    details?: string;
    actor?: string;
    timestamp?: string;
    created_at?: string;
  }[];
  integrations: {
    connected_count: number;
    total_count: number;
    items: { id: string; name: string; configured: boolean }[];
  };
}

export interface LiveReportsSummary {
  generated_at: string;
  data_state: "LIVE_DATA" | "NO_DATA_AVAILABLE";
  counts: {
    incidents_total: number;
    ip_analyses: number;
    email_analyses: number;
    url_analyses: number;
    sms_events: number;
    caller_reports: number;
    device_analyses: number;
    threat_events: number;
    saved_reports: number;
  };
  incidents_by_severity: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
  };
  recent_incidents: {
    id?: string;
    incident_id?: string;
    title?: string;
    summary?: string;
    risk_level: string;
    status?: string;
    created_at?: string;
  }[];
  reports: {
    id: string;
    title: string;
    report_type: string;
    summary: string;
    created_at: string;
  }[];
}

export interface AuditEntry {
  id?: string;
  action: string;
  resource?: string;
  details?: string;
  actor?: string;
  timestamp?: string;
  created_at?: string;
}

export class AuthApiError extends Error {
  status?: number;
  code?: string;
  constructor(message: string, status?: number, code?: string) {
    super(message);
    this.name = "AuthApiError";
    this.status = status;
    this.code = code;
  }
}

async function rawRequest<T>(
  path: string,
  options: { method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE"; body?: unknown } = {},
): Promise<T> {
  const { method = "GET", body } = options;
  const headers = buildAuthHeaders(body !== undefined ? { "Content-Type": "application/json" } : undefined);
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    credentials: "include",
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new AuthApiError(
      data?.detail || `Request failed (${res.status})`,
      res.status,
      data?.code,
    );
  }
  return data as T;
}

export const authApi = {
  bootstrapStatus: () => rawRequest<BootstrapStatus>("/auth/bootstrap-status"),

  bootstrapAdmin: async (payload: {
    full_name: string;
    username: string;
    email: string;
    password: string;
  }) => {
    const res = await rawRequest<{ access_token: string; user: AuthUser }>("/auth/bootstrap-admin", {
      method: "POST",
      body: payload,
    });
    setAccessToken(res.access_token);
    return res;
  },

  register: async (payload: {
    full_name: string;
    username: string;
    email: string;
    password: string;
  }) => {
    const res = await rawRequest<{ access_token: string; user: AuthUser; message?: string }>(
      "/auth/register",
      { method: "POST", body: payload },
    );
    setAccessToken(res.access_token);
    return res;
  },

  login: async (payload: { username: string; password: string; remember_me: boolean }) => {
    const res = await rawRequest<{ access_token: string; user: AuthUser }>("/auth/login", {
      method: "POST",
      body: payload,
    });
    setAccessToken(res.access_token);
    return res;
  },

  logout: async () => {
    try {
      await rawRequest("/auth/logout", { method: "POST" });
    } finally {
      setAccessToken(null);
    }
  },

  me: () => rawRequest<AuthUser>("/auth/me"),

  forgotPassword: (email: string) =>
    rawRequest<{ message: string; smtp_configured: boolean }>("/auth/forgot-password", {
      method: "POST",
      body: { email },
    }),

  resetPassword: (payload: { token: string; new_password: string }) =>
    rawRequest<{ message: string }>("/auth/reset-password", { method: "POST", body: payload }),

  myAccessRequests: () => rawRequest<{ requests: AccessRequest[] }>("/access-requests/mine"),

  submitAccessRequest: (payload: { requested_modules: ModuleKey[]; reason: string }) =>
    rawRequest<AccessRequest>("/access-requests", { method: "POST", body: payload }),

  dashboardSummary: () => rawRequest<DashboardSummary>("/dashboard/summary"),

  liveReportsSummary: () => rawRequest<LiveReportsSummary>("/reports/live-summary"),

  generateReport: (payload: { title: string; report_type: string }) =>
    rawRequest<{ id: string; title: string; report_type: string; summary: string; created_at: string }>(
      "/reports/generate",
      { method: "POST", body: payload },
    ),

  notifications: () =>
    rawRequest<{
      notifications: {
        id: string;
        title: string;
        body?: string;
        severity?: string;
        is_read?: boolean;
        created_at: string;
      }[];
      unread_count: number;
    }>("/notifications"),

  markNotificationRead: (id: string) =>
    rawRequest(`/notifications/${encodeURIComponent(id)}/read`, { method: "PATCH" }),

  admin: {
    meta: () =>
      rawRequest<{
        roles: { key: RoleKey; label: string; default_modules: ModuleKey[] }[];
        modules: ModuleKey[];
      }>("/admin/meta"),

    users: () => rawRequest<{ users: AuthUser[]; count: number }>("/admin/users"),

    createUser: (payload: {
      full_name: string;
      username: string;
      email: string;
      password: string;
      role: RoleKey;
      modules: ModuleKey[];
    }) => rawRequest<AuthUser>("/admin/users", { method: "POST", body: payload }),

    updateUser: (
      userId: string,
      payload: { full_name?: string; role?: RoleKey; modules?: ModuleKey[]; is_active?: boolean },
    ) => rawRequest<AuthUser>(`/admin/users/${encodeURIComponent(userId)}`, { method: "PATCH", body: payload }),

    issueResetToken: (userId: string) =>
      rawRequest<{
        user_id: string;
        username: string;
        reset_token: string;
        expires_at: string;
        note: string;
      }>(`/admin/users/${encodeURIComponent(userId)}/reset-token`, { method: "POST" }),

    accessRequests: () =>
      rawRequest<{ requests: AccessRequest[]; count: number }>("/admin/access-requests"),

    reviewAccessRequest: (requestId: string, status: "APPROVED" | "DENIED") =>
      rawRequest<AccessRequest>(`/admin/access-requests/${encodeURIComponent(requestId)}`, {
        method: "PATCH",
        body: { status },
      }),

    audit: (limit = 100) => rawRequest<{ logs: AuditEntry[] }>(`/admin/audit?limit=${limit}`),
  },
};
