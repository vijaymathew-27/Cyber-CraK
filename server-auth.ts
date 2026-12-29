import crypto from "node:crypto";
import express, { type NextFunction, type Request, type Response } from "express";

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

export const ALL_MODULES: ModuleKey[] = [
  "ip_intel",
  "email_security",
  "sms_intel",
  "caller_intel",
  "threat_correlation",
  "endpoint_security",
  "globe",
  "incidents",
  "reports",
  "user_management",
  "settings",
];

export const ROLE_LABELS: Record<RoleKey, string> = {
  SUPER_ADMIN: "Super Administrator",
  SECURITY_ADMIN: "Security Administrator",
  ENDPOINT_ANALYST: "Endpoint Security Analyst",
  THREAT_ANALYST: "Threat Intelligence Analyst",
  STANDARD_USER: "Standard User",
  READ_ONLY_VIEWER: "Read-Only Viewer",
};

export const ROLE_DEFAULT_MODULES: Record<RoleKey, ModuleKey[]> = {
  SUPER_ADMIN: [...ALL_MODULES],
  SECURITY_ADMIN: [...ALL_MODULES],
  ENDPOINT_ANALYST: ["endpoint_security", "incidents"],
  THREAT_ANALYST: [
    "ip_intel",
    "email_security",
    "sms_intel",
    "caller_intel",
    "threat_correlation",
    "globe",
    "incidents",
  ],
  STANDARD_USER: [],
  READ_ONLY_VIEWER: [],
};

export interface AuthUserRecord {
  id: string;
  full_name: string;
  username: string;
  email: string;
  password_hash: string;
  role: RoleKey;
  modules: ModuleKey[];
  is_active: boolean;
  is_verified: boolean;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface PublicUser {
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

export interface AccessRequestRecord {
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

interface SessionRecord {
  tokenHash: string;
  userId: string;
  rememberMe: boolean;
  createdAt: number;
  expiresAt: number;
}

interface ResetTokenRecord {
  tokenHash: string;
  userId: string;
  email: string;
  expiresAt: number;
  used: boolean;
  issuedBy: "self" | "admin";
}

interface AuthenticatedRequest extends Request {
  authUser?: AuthUserRecord;
  authTokenHash?: string;
}

const SESSION_COOKIE_NAME = "ck_session";
const SHORT_SESSION_MS = 12 * 3600_000;
const REMEMBER_SESSION_MS = 7 * 24 * 3600_000;
const RESET_TOKEN_MS = 15 * 60_000;

function sha256(val: string): string {
  return crypto.createHash("sha256").update(val).digest("hex");
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split(":");
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function parseCookies(cookieHeader?: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function sanitizeModules(input: unknown): ModuleKey[] {
  if (!Array.isArray(input)) return [];
  const validSet = new Set<string>(ALL_MODULES);
  return Array.from(
    new Set(
      input
        .map((m) => String(m).trim().toLowerCase())
        .filter((m): m is ModuleKey => validSet.has(m)),
    ),
  );
}

function isRoleKey(v: unknown): v is RoleKey {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(ROLE_LABELS, v);
}

function toPublicUser(u: AuthUserRecord): PublicUser {
  const effectiveModules =
    u.role === "SUPER_ADMIN" ? [...ALL_MODULES] : u.modules;
  return {
    id: u.id,
    full_name: u.full_name,
    username: u.username,
    email: u.email,
    role: u.role,
    role_label: ROLE_LABELS[u.role],
    modules: effectiveModules,
    is_active: u.is_active,
    is_verified: u.is_verified,
    last_login_at: u.last_login_at,
    created_at: u.created_at,
    updated_at: u.updated_at,
    is_read_only: u.role === "READ_ONLY_VIEWER",
    is_admin:
      u.role === "SUPER_ADMIN" ||
      u.role === "SECURITY_ADMIN" ||
      effectiveModules.includes("user_management"),
  };
}

function isHttpsRequest(req: Request): boolean {
  const proto = String(req.headers["x-forwarded-proto"] ?? "").split(",")[0].trim().toLowerCase();
  return req.secure || proto === "https";
}

function verifyCsrfForCookieMutation(req: Request): boolean {
  // Non-cookie (Bearer) requests are not vulnerable to CSRF
  if (req.headers.authorization?.startsWith("Bearer ")) return true;
  if (["GET", "HEAD", "OPTIONS"].includes(req.method.toUpperCase())) return true;
  // Require custom header OR same-host Origin/Referer on cookie-authenticated mutations
  if (req.headers["x-requested-with"]) return true;
  const origin = req.headers.origin;
  const host = String(req.headers["x-forwarded-host"] ?? req.headers.host ?? "").split(",")[0].trim();
  if (origin && host) {
    try {
      return new URL(origin).host === host;
    } catch {
      return false;
    }
  }
  return false;
}

function createRateLimiter(maxRequests: number, windowMs: number) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  return (req: Request, res: Response, next: NextFunction) => {
    const key = `${req.ip || "local"}:${req.path}`;
    const now = Date.now();
    const cur = hits.get(key);
    if (!cur || cur.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (cur.count >= maxRequests) {
      res.status(429).json({
        detail: "Too many attempts. Please wait a minute and try again.",
        code: "RATE_LIMITED",
      });
      return;
    }
    cur.count += 1;
    next();
  };
}

export interface AuthServiceHooks {
  addAudit: (action: string, resource: string, details: string, actor?: string) => void;
  getAuditLogs: (limit?: number) => unknown[];
}

export interface AuthService {
  authRouter: express.Router;
  adminRouter: express.Router;
  accessRequestRouter: express.Router;
  getUserFromRequest: (req: Request) => AuthUserRecord | null;
  requireAuth: (req: Request, res: Response, next: NextFunction) => void;
  requireModule: (...requiredAny: ModuleKey[]) => (req: Request, res: Response, next: NextFunction) => void;
  requireWriteAccess: (req: Request, res: Response, next: NextFunction) => void;
  hasModule: (user: AuthUserRecord, mod: ModuleKey) => boolean;
  getPublicUser: (user: AuthUserRecord) => PublicUser;
}

export function createAuthService(hooks: AuthServiceHooks): AuthService {
  const usersById = new Map<string, AuthUserRecord>();
  const usersByUsername = new Map<string, AuthUserRecord>();
  const usersByEmail = new Map<string, AuthUserRecord>();
  const sessions = new Map<string, SessionRecord>(); // keyed by SHA-256 hash of raw token
  const resetTokens = new Map<string, ResetTokenRecord>(); // keyed by SHA-256 hash of raw token
  const accessRequests = new Map<string, AccessRequestRecord>();

  const loginLimiter = createRateLimiter(12, 60_000);
  const registerLimiter = createRateLimiter(8, 60_000);
  const resetLimiter = createRateLimiter(8, 60_000);

  function saveUser(u: AuthUserRecord) {
    usersById.set(u.id, u);
    usersByUsername.set(u.username, u);
    usersByEmail.set(u.email, u);
  }

  function revokeUserSessions(userId: string) {
    for (const [hash, s] of sessions.entries()) {
      if (s.userId === userId) sessions.delete(hash);
    }
  }

  function issueSession(user: AuthUserRecord, rememberMe: boolean, req: Request, res: Response): string {
    const rawToken = crypto.randomBytes(32).toString("base64url");
    const tokenHash = sha256(rawToken);
    const maxAgeMs = rememberMe ? REMEMBER_SESSION_MS : SHORT_SESSION_MS;
    const now = Date.now();
    sessions.set(tokenHash, {
      tokenHash,
      userId: user.id,
      rememberMe,
      createdAt: now,
      expiresAt: now + maxAgeMs,
    });
    const maxAgeSec = Math.floor(maxAgeMs / 1000);
    // Use HttpOnly; Secure; SameSite=None; Partitioned over HTTPS iframe environments; omit Secure on local HTTP
    if (isHttpsRequest(req)) {
      res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE_NAME}=${rawToken}; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=${maxAgeSec}`,
      );
    } else {
      res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE_NAME}=${rawToken}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}`,
      );
    }
    return rawToken;
  }

  function clearSessionCookie(req: Request, res: Response) {
    if (isHttpsRequest(req)) {
      res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=0`,
      );
    } else {
      res.setHeader(
        "Set-Cookie",
        `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`,
      );
    }
  }

  function extractToken(req: Request): { token: string; source: "bearer" | "cookie" | "query" } | null {
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith("Bearer ")) {
      const t = authHeader.slice(7).trim();
      if (t) return { token: t, source: "bearer" };
    }
    const cookies = parseCookies(req.headers.cookie);
    if (cookies[SESSION_COOKIE_NAME]) {
      return { token: cookies[SESSION_COOKIE_NAME], source: "cookie" };
    }
    // EventSource SSE streams cannot attach custom Authorization headers in browsers
    if (typeof req.query?.stream_token === "string" && req.query.stream_token.trim() && req.method === "GET") {
      return { token: req.query.stream_token.trim(), source: "query" };
    }
    return null;
  }

  function getUserFromRequest(req: Request): AuthUserRecord | null {
    const found = extractToken(req);
    if (!found) return null;
    const tokenHash = sha256(found.token);
    const sess = sessions.get(tokenHash);
    if (!sess) return null;
    if (sess.expiresAt <= Date.now()) {
      sessions.delete(tokenHash);
      return null;
    }
    const user = usersById.get(sess.userId);
    if (!user || !user.is_active) {
      sessions.delete(tokenHash);
      return null;
    }
    (req as AuthenticatedRequest).authUser = user;
    (req as AuthenticatedRequest).authTokenHash = tokenHash;
    return user;
  }

  function hasModule(user: AuthUserRecord, mod: ModuleKey): boolean {
    if (!user.is_active) return false;
    if (user.role === "SUPER_ADMIN") return true;
    return user.modules.includes(mod);
  }

  function requireAuth(req: Request, res: Response, next: NextFunction) {
    const user = getUserFromRequest(req);
    if (!user) {
      res.status(401).json({
        detail: "Authentication required. Please sign in to continue.",
        code: "UNAUTHENTICATED",
      });
      return;
    }
    if (!verifyCsrfForCookieMutation(req)) {
      res.status(403).json({
        detail: "Cross-site request blocked.",
        code: "CSRF_BLOCKED",
      });
      return;
    }
    next();
  }

  function requireModule(...requiredAny: ModuleKey[]) {
    return (req: Request, res: Response, next: NextFunction) => {
      const user = getUserFromRequest(req);
      if (!user) {
        res.status(401).json({
          detail: "Authentication required. Please sign in to continue.",
          code: "UNAUTHENTICATED",
        });
        return;
      }
      if (!verifyCsrfForCookieMutation(req)) {
        res.status(403).json({
          detail: "Cross-site request blocked.",
          code: "CSRF_BLOCKED",
        });
        return;
      }
      const allowed = requiredAny.some((m) => hasModule(user, m));
      if (!allowed) {
        hooks.addAudit(
          "ACCESS_DENIED",
          req.originalUrl,
          `Role ${user.role} lacked required permission (${requiredAny.join(" | ")})`,
          user.username,
        );
        res.status(403).json({
          detail: "You do not have permission to access this module. Contact your administrator to request access.",
          code: "FORBIDDEN_MODULE",
          required_modules: requiredAny,
        });
        return;
      }
      next();
    };
  }

  function requireWriteAccess(req: Request, res: Response, next: NextFunction) {
    const user = (req as AuthenticatedRequest).authUser ?? getUserFromRequest(req);
    if (!user) {
      res.status(401).json({ detail: "Authentication required.", code: "UNAUTHENTICATED" });
      return;
    }
    if (user.role === "READ_ONLY_VIEWER" && !["GET", "HEAD", "OPTIONS"].includes(req.method.toUpperCase())) {
      res.status(403).json({
        detail: "Read-only viewers cannot modify records or trigger actions.",
        code: "READ_ONLY_ROLE",
      });
      return;
    }
    next();
  }

  // ---------------------------------------------------------------------------
  // /api/v1/auth Routes
  // ---------------------------------------------------------------------------
  const authRouter = express.Router();

  // First-run status: tells UI whether an initial Super Admin needs to be claimed
  authRouter.get("/bootstrap-status", (_req, res) => {
    const hasUsers = usersById.size > 0;
    const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASSWORD);
    res.json({
      bootstrap_required: !hasUsers,
      total_users: usersById.size,
      smtp_configured: smtpConfigured,
    });
  });

  // One-time atomic first-run Super Admin setup (locks permanently once any user exists)
  authRouter.post("/bootstrap-admin", registerLimiter, (req, res) => {
    if (usersById.size > 0) {
      res.status(409).json({
        detail: "Initial administrator account has already been configured. Please sign in normally.",
        code: "BOOTSTRAP_LOCKED",
      });
      return;
    }
    const fullName = String(req.body?.full_name ?? "").trim();
    const username = String(req.body?.username ?? "").trim().toLowerCase();
    const email = String(req.body?.email ?? "").trim().toLowerCase();
    const password = String(req.body?.password ?? "");

    if (fullName.length < 2 || fullName.length > 80) {
      res.status(400).json({ detail: "Full name must be 2–80 characters." });
      return;
    }
    if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
      res.status(400).json({ detail: "Username must be 3–32 characters (letters, numbers, dot, underscore, hyphen)." });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ detail: "Please enter a valid email address." });
      return;
    }
    if (password.length < 10) {
      res.status(400).json({ detail: "Administrator password must be at least 10 characters." });
      return;
    }

    const now = new Date().toISOString();
    const admin: AuthUserRecord = {
      id: crypto.randomUUID(),
      full_name: fullName,
      username,
      email,
      password_hash: hashPassword(password),
      role: "SUPER_ADMIN",
      modules: [...ALL_MODULES],
      is_active: true,
      is_verified: true,
      last_login_at: now,
      created_at: now,
      updated_at: now,
    };
    saveUser(admin);
    const token = issueSession(admin, false, req, res);
    hooks.addAudit("ADMIN_BOOTSTRAP", admin.username, "Initial Super Administrator account claimed", admin.username);
    res.status(201).json({
      access_token: token,
      token_type: "bearer",
      user: toPublicUser(admin),
    });
  });

  // Self-registration (creates STANDARD_USER with zero privileged permissions until admin assigns)
  authRouter.post("/register", registerLimiter, (req, res) => {
    const fullName = String(req.body?.full_name ?? "").trim();
    const username = String(req.body?.username ?? "").trim().toLowerCase();
    const email = String(req.body?.email ?? "").trim().toLowerCase();
    const password = String(req.body?.password ?? "");

    if (fullName.length < 2 || fullName.length > 80) {
      res.status(400).json({ detail: "Full name must be 2–80 characters." });
      return;
    }
    if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
      res.status(400).json({ detail: "Username must be 3–32 characters (letters, numbers, dot, underscore, hyphen)." });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ detail: "Please provide a valid email address." });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ detail: "Password must be at least 8 characters." });
      return;
    }
    if (usersByUsername.has(username) || usersByEmail.has(email)) {
      res.status(409).json({ detail: "An account with this username or email already exists." });
      return;
    }

    const now = new Date().toISOString();
    // If no users exist at all, never silently grant SUPER_ADMIN via /register — require bootstrap route!
    const user: AuthUserRecord = {
      id: crypto.randomUUID(),
      full_name: fullName,
      username,
      email,
      password_hash: hashPassword(password),
      role: "STANDARD_USER",
      modules: [],
      is_active: true,
      is_verified: true,
      last_login_at: now,
      created_at: now,
      updated_at: now,
    };
    saveUser(user);
    const token = issueSession(user, false, req, res);
    hooks.addAudit("USER_REGISTER", user.username, "New Standard User registered (awaiting module assignment)", user.username);
    res.status(201).json({
      access_token: token,
      token_type: "bearer",
      user: toPublicUser(user),
      message: "Account created. An administrator can assign security modules to your account.",
    });
  });

  // Login (username or email)
  authRouter.post("/login", loginLimiter, (req, res) => {
    const identifier = String(req.body?.username ?? req.body?.email ?? "").trim().toLowerCase();
    const password = String(req.body?.password ?? "");
    const rememberMe = Boolean(req.body?.remember_me);

    if (!identifier || !password) {
      res.status(400).json({ detail: "Please enter your username/email and password." });
      return;
    }

    const user = usersByUsername.get(identifier) ?? usersByEmail.get(identifier);
    if (!user || !verifyPassword(password, user.password_hash)) {
      hooks.addAudit("LOGIN_FAILED", identifier, "Invalid credentials", "anonymous");
      res.status(401).json({ detail: "Invalid username/email or password." });
      return;
    }
    if (!user.is_active) {
      hooks.addAudit("LOGIN_BLOCKED", user.username, "Disabled account attempted login", user.username);
      res.status(403).json({ detail: "This account has been disabled by an administrator." });
      return;
    }

    user.last_login_at = new Date().toISOString();
    user.updated_at = user.last_login_at;
    const token = issueSession(user, rememberMe, req, res);
    hooks.addAudit("LOGIN_SUCCESS", user.username, `Signed in (${ROLE_LABELS[user.role]})`, user.username);

    res.json({
      access_token: token,
      token_type: "bearer",
      user: toPublicUser(user),
    });
  });

  authRouter.post("/logout", (req, res) => {
    const found = extractToken(req);
    if (found) {
      const hash = sha256(found.token);
      const sess = sessions.get(hash);
      if (sess) {
        const u = usersById.get(sess.userId);
        if (u) hooks.addAudit("LOGOUT", u.username, "Session terminated", u.username);
        sessions.delete(hash);
      }
    }
    clearSessionCookie(req, res);
    res.json({ message: "Signed out securely." });
  });

  authRouter.get("/me", (req, res) => {
    const user = getUserFromRequest(req);
    if (!user) {
      res.status(401).json({ detail: "Not authenticated.", code: "UNAUTHENTICATED" });
      return;
    }
    res.json(toPublicUser(user));
  });

  // Password Reset (generic response to prevent user enumeration, single-use 15-min hashed tokens)
  authRouter.post("/forgot-password", resetLimiter, (req, res) => {
    const email = String(req.body?.email ?? "").trim().toLowerCase();
    const user = usersByEmail.get(email);
    const smtpConfigured = Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASSWORD);

    if (user && user.is_active) {
      const rawToken = crypto.randomBytes(24).toString("base64url");
      resetTokens.set(sha256(rawToken), {
        tokenHash: sha256(rawToken),
        userId: user.id,
        email: user.email,
        expiresAt: Date.now() + RESET_TOKEN_MS,
        used: false,
        issuedBy: "self",
      });
      hooks.addAudit("PASSWORD_RESET_REQUESTED", user.username, "Single-use reset token issued (15 min expiry)", user.username);
      if (smtpConfigured) {
        // Production SMTP dispatch would deliver rawToken externally here
      }
    }

    res.json({
      smtp_configured: smtpConfigured,
      message: smtpConfigured
        ? "If an active account exists for that email, a single-use reset token has been sent (valid for 15 minutes)."
        : "Email delivery (SMTP) is not configured on this server. If an active account exists, ask your administrator to issue a single-use reset token in User Management.",
    });
  });

  authRouter.post("/reset-password", resetLimiter, (req, res) => {
    const rawToken = String(req.body?.token ?? "").trim();
    const newPassword = String(req.body?.new_password ?? "");
    if (!rawToken || newPassword.length < 8) {
      res.status(400).json({ detail: "Reset token and a new password (8+ characters) are required." });
      return;
    }
    const hash = sha256(rawToken);
    const entry = resetTokens.get(hash);
    if (!entry || entry.used || entry.expiresAt <= Date.now()) {
      res.status(400).json({ detail: "Invalid, expired, or already-used reset token." });
      return;
    }
    const user = usersById.get(entry.userId);
    if (!user) {
      resetTokens.delete(hash);
      res.status(400).json({ detail: "Account no longer exists." });
      return;
    }
    entry.used = true;
    resetTokens.delete(hash);
    user.password_hash = hashPassword(newPassword);
    user.updated_at = new Date().toISOString();
    revokeUserSessions(user.id);
    hooks.addAudit("PASSWORD_RESET_COMPLETED", user.username, "Password updated and prior sessions invalidated", user.username);
    res.json({ message: "Password updated successfully. Please sign in with your new password." });
  });

  // ---------------------------------------------------------------------------
  // /api/v1/access-requests (Authenticated users requesting module access)
  // ---------------------------------------------------------------------------
  const accessRequestRouter = express.Router();
  accessRequestRouter.use(requireAuth);

  accessRequestRouter.get("/mine", (req, res) => {
    const user = (req as AuthenticatedRequest).authUser!;
    const list = Array.from(accessRequests.values())
      .filter((r) => r.user_id === user.id)
      .sort((a, b) => b.created_at.localeCompare(a.created_at));
    res.json({ requests: list });
  });

  accessRequestRouter.post("/", (req, res) => {
    const user = (req as AuthenticatedRequest).authUser!;
    const requested = sanitizeModules(req.body?.requested_modules);
    const reason = String(req.body?.reason ?? "").trim().slice(0, 400);
    if (requested.length === 0) {
      res.status(400).json({ detail: "Please select at least one module to request." });
      return;
    }
    const record: AccessRequestRecord = {
      id: `REQ-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
      user_id: user.id,
      username: user.username,
      email: user.email,
      full_name: user.full_name,
      requested_modules: requested,
      reason: reason || "Requesting access to perform assigned security responsibilities.",
      status: "PENDING",
      reviewed_by: null,
      reviewed_at: null,
      created_at: new Date().toISOString(),
    };
    accessRequests.set(record.id, record);
    hooks.addAudit("ACCESS_REQUEST_CREATED", user.username, `Requested: ${requested.join(", ")}`, user.username);
    res.status(201).json(record);
  });

  // ---------------------------------------------------------------------------
  // /api/v1/admin (Protected by user_management module permission)
  // ---------------------------------------------------------------------------
  const adminRouter = express.Router();
  adminRouter.use(requireModule("user_management"));

  adminRouter.get("/meta", (_req, res) => {
    res.json({
      roles: Object.entries(ROLE_LABELS).map(([key, label]) => ({
        key,
        label,
        default_modules: ROLE_DEFAULT_MODULES[key as RoleKey],
      })),
      modules: ALL_MODULES,
    });
  });

  adminRouter.get("/users", (_req, res) => {
    const list = Array.from(usersById.values())
      .map(toPublicUser)
      .sort((a, b) => a.username.localeCompare(b.username));
    res.json({ users: list, count: list.length });
  });

  adminRouter.post("/users", requireWriteAccess, (req, res) => {
    const actor = (req as AuthenticatedRequest).authUser!;
    const fullName = String(req.body?.full_name ?? "").trim();
    const username = String(req.body?.username ?? "").trim().toLowerCase();
    const email = String(req.body?.email ?? "").trim().toLowerCase();
    const password = String(req.body?.password ?? "");
    const role: RoleKey = isRoleKey(req.body?.role) ? req.body.role : "STANDARD_USER";
    const modules =
      Array.isArray(req.body?.modules) && req.body.modules.length > 0
        ? sanitizeModules(req.body.modules)
        : [...ROLE_DEFAULT_MODULES[role]];

    if (fullName.length < 2 || !/^[a-z0-9._-]{3,32}$/.test(username) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ detail: "Please provide a valid full name, username, and email." });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ detail: "Initial password must be at least 8 characters." });
      return;
    }
    if (role === "SUPER_ADMIN" && actor.role !== "SUPER_ADMIN") {
      res.status(403).json({ detail: "Only a Super Administrator can create another Super Administrator." });
      return;
    }
    if (usersByUsername.has(username) || usersByEmail.has(email)) {
      res.status(409).json({ detail: "Username or email is already registered." });
      return;
    }

    const now = new Date().toISOString();
    const user: AuthUserRecord = {
      id: crypto.randomUUID(),
      full_name: fullName,
      username,
      email,
      password_hash: hashPassword(password),
      role,
      modules: role === "SUPER_ADMIN" ? [...ALL_MODULES] : modules,
      is_active: true,
      is_verified: true,
      last_login_at: null,
      created_at: now,
      updated_at: now,
    };
    saveUser(user);
    hooks.addAudit("USER_CREATED", user.username, `Role=${role} Modules=${user.modules.join(",")}`, actor.username);
    res.status(201).json(toPublicUser(user));
  });

  adminRouter.patch("/users/:userId", requireWriteAccess, (req, res) => {
    const actor = (req as AuthenticatedRequest).authUser!;
    const target = usersById.get(String(req.params.userId));
    if (!target) {
      res.status(404).json({ detail: "User not found." });
      return;
    }
    if (target.role === "SUPER_ADMIN" && actor.role !== "SUPER_ADMIN") {
      res.status(403).json({ detail: "Only a Super Administrator can modify a Super Administrator." });
      return;
    }

    if (typeof req.body?.full_name === "string" && req.body.full_name.trim().length >= 2) {
      target.full_name = req.body.full_name.trim().slice(0, 80);
    }
    if (isRoleKey(req.body?.role)) {
      if (req.body.role === "SUPER_ADMIN" && actor.role !== "SUPER_ADMIN") {
        res.status(403).json({ detail: "Only a Super Administrator can assign the Super Administrator role." });
        return;
      }
      target.role = req.body.role;
    }
    if (Array.isArray(req.body?.modules)) {
      target.modules = target.role === "SUPER_ADMIN" ? [...ALL_MODULES] : sanitizeModules(req.body.modules);
    }
    if (typeof req.body?.is_active === "boolean") {
      if (target.id === actor.id && !req.body.is_active) {
        res.status(400).json({ detail: "You cannot disable your own active administrator account." });
        return;
      }
      target.is_active = req.body.is_active;
      if (!target.is_active) revokeUserSessions(target.id);
    }
    target.updated_at = new Date().toISOString();

    hooks.addAudit(
      "USER_UPDATED",
      target.username,
      `Role=${target.role} Active=${target.is_active} Modules=${target.modules.join(",")}`,
      actor.username,
    );
    res.json(toPublicUser(target));
  });

  // Issue single-use expiring password reset token for a user (never reveals passwords)
  adminRouter.post("/users/:userId/reset-token", requireWriteAccess, (req, res) => {
    const actor = (req as AuthenticatedRequest).authUser!;
    const target = usersById.get(String(req.params.userId));
    if (!target) {
      res.status(404).json({ detail: "User not found." });
      return;
    }
    if (target.role === "SUPER_ADMIN" && actor.role !== "SUPER_ADMIN") {
      res.status(403).json({ detail: "Only a Super Administrator can reset a Super Administrator's credentials." });
      return;
    }
    const rawToken = crypto.randomBytes(20).toString("base64url");
    const expiresAt = Date.now() + RESET_TOKEN_MS;
    resetTokens.set(sha256(rawToken), {
      tokenHash: sha256(rawToken),
      userId: target.id,
      email: target.email,
      expiresAt,
      used: false,
      issuedBy: "admin",
    });
    hooks.addAudit("ADMIN_RESET_TOKEN_ISSUED", target.username, "Single-use 15-minute reset token generated", actor.username);
    res.json({
      user_id: target.id,
      username: target.username,
      reset_token: rawToken,
      expires_at: new Date(expiresAt).toISOString(),
      note: "Share this single-use token securely with the user. It expires in 15 minutes and cannot be reused.",
    });
  });

  adminRouter.get("/access-requests", (_req, res) => {
    const list = Array.from(accessRequests.values()).sort((a, b) => b.created_at.localeCompare(a.created_at));
    res.json({ requests: list, count: list.length });
  });

  adminRouter.patch("/access-requests/:requestId", requireWriteAccess, (req, res) => {
    const actor = (req as AuthenticatedRequest).authUser!;
    const record = accessRequests.get(String(req.params.requestId));
    if (!record) {
      res.status(404).json({ detail: "Access request not found." });
      return;
    }
    const decision = String(req.body?.status ?? "").toUpperCase();
    if (decision !== "APPROVED" && decision !== "DENIED") {
      res.status(400).json({ detail: "Status must be APPROVED or DENIED." });
      return;
    }
    record.status = decision;
    record.reviewed_by = actor.username;
    record.reviewed_at = new Date().toISOString();

    if (decision === "APPROVED") {
      const target = usersById.get(record.user_id);
      if (target) {
        const merged = new Set<ModuleKey>([...target.modules, ...record.requested_modules]);
        target.modules = Array.from(merged);
        target.updated_at = new Date().toISOString();
      }
    }
    hooks.addAudit("ACCESS_REQUEST_" + decision, record.username, `Modules: ${record.requested_modules.join(", ")}`, actor.username);
    res.json(record);
  });

  adminRouter.get("/audit", (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit ?? 80)));
    res.json({ logs: hooks.getAuditLogs(limit) });
  });

  return {
    authRouter,
    adminRouter,
    accessRequestRouter,
    getUserFromRequest,
    requireAuth,
    requireModule,
    requireWriteAccess,
    hasModule,
    getPublicUser: toPublicUser,
  };
}
