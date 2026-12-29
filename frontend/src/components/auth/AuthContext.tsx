import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  authApi,
  MODULE_META,
  type AuthUser,
  type BootstrapStatus,
  type ModuleKey,
} from "../../services/authApi";

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  bootstrapStatus: BootstrapStatus | null;
  isAuthenticated: boolean;
  isAdmin: boolean;
  isReadOnly: boolean;
  hasModule: (moduleKey: ModuleKey) => boolean;
  hasAnyModule: (keys: ModuleKey[]) => boolean;
  landingRouteForUser: (u: AuthUser | null) => string;
  login: (username: string, password: string, rememberMe: boolean) => Promise<AuthUser>;
  register: (payload: {
    full_name: string;
    username: string;
    email: string;
    password: string;
  }) => Promise<AuthUser>;
  bootstrapAdmin: (payload: {
    full_name: string;
    username: string;
    email: string;
    password: string;
  }) => Promise<AuthUser>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<AuthUser | null>;
  refreshBootstrap: () => Promise<BootstrapStatus | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function getLandingRouteForUser(user: AuthUser | null): string {
  if (!user) return "/login";
  if (user.modules.length === 0) return "/no-access";
  if (user.modules.length === 1) {
    const only = user.modules[0];
    return MODULE_META[only]?.route ?? "/";
  }
  return "/";
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [bootstrapStatus, setBootstrapStatus] = useState<BootstrapStatus | null>(null);

  const refreshBootstrap = useCallback(async () => {
    try {
      const status = await authApi.bootstrapStatus();
      setBootstrapStatus(status);
      return status;
    } catch {
      return null;
    }
  }, []);

  const refreshSession = useCallback(async () => {
    try {
      const me = await authApi.me();
      setUser(me);
      return me;
    } catch {
      setUser(null);
      return null;
    }
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [bs, me] = await Promise.all([
          authApi.bootstrapStatus().catch(() => null),
          authApi.me().catch(() => null),
        ]);
        if (!active) return;
        setBootstrapStatus(bs);
        setUser(me);
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async (username: string, password: string, rememberMe: boolean) => {
    const res = await authApi.login({ username, password, remember_me: rememberMe });
    setUser(res.user);
    setBootstrapStatus((prev) => (prev ? { ...prev, bootstrap_required: false } : prev));
    return res.user;
  }, []);

  const register = useCallback(
    async (payload: { full_name: string; username: string; email: string; password: string }) => {
      const res = await authApi.register(payload);
      setUser(res.user);
      setBootstrapStatus((prev) => (prev ? { ...prev, bootstrap_required: false } : prev));
      return res.user;
    },
    [],
  );

  const bootstrapAdmin = useCallback(
    async (payload: { full_name: string; username: string; email: string; password: string }) => {
      const res = await authApi.bootstrapAdmin(payload);
      setUser(res.user);
      setBootstrapStatus({ bootstrap_required: false, total_users: 1, smtp_configured: false });
      return res.user;
    },
    [],
  );

  const logout = useCallback(async () => {
    await authApi.logout();
    setUser(null);
  }, []);

  const hasModule = useCallback(
    (moduleKey: ModuleKey) => {
      if (!user) return false;
      if (user.role === "SUPER_ADMIN") return true;
      return user.modules.includes(moduleKey);
    },
    [user],
  );

  const hasAnyModule = useCallback(
    (keys: ModuleKey[]) => {
      if (!user) return false;
      if (user.role === "SUPER_ADMIN") return true;
      return keys.some((k) => user.modules.includes(k));
    },
    [user],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      loading,
      bootstrapStatus,
      isAuthenticated: Boolean(user),
      isAdmin: Boolean(user && (user.is_admin || user.modules.includes("user_management"))),
      isReadOnly: Boolean(user && user.is_read_only),
      hasModule,
      hasAnyModule,
      landingRouteForUser: getLandingRouteForUser,
      login,
      register,
      bootstrapAdmin,
      logout,
      refreshSession,
      refreshBootstrap,
    }),
    [
      user,
      loading,
      bootstrapStatus,
      hasModule,
      hasAnyModule,
      login,
      register,
      bootstrapAdmin,
      logout,
      refreshSession,
      refreshBootstrap,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
