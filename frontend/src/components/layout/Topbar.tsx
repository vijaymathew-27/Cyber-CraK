import { useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  Bell,
  HelpCircle,
  LogOut,
  Menu,
  Moon,
  Search,
  Settings,
  ShieldCheck,
  Sun,
  Users,
} from "lucide-react";
import { cn } from "../../lib/utils";
import { useTheme } from "../../theme/ThemeProvider";
import { useAuth } from "../auth/AuthContext";
import { useSystemTransition } from "../motion/SystemTransitionContext";
import { useDataMode } from "../../context/DataModeContext";
import { authApi } from "../../services/authApi";
import { SEARCHABLE_ROUTES } from "./navigation";

interface NotificationItem {
  id: string;
  title: string;
  body?: string;
  severity?: string;
  is_read?: boolean;
  created_at: string;
}

export function Topbar({
  onOpenMobileNav,
  onOpenTour,
}: {
  onOpenMobileNav: () => void;
  onOpenTour?: () => void;
}) {
  const { user, hasModule } = useAuth();
  const { requestLogout } = useSystemTransition();
  const { mode, setMode } = useDataMode();
  const { theme, applyTheme, themeForMode } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();

  const toggleTheme = () => {
    const next = theme.mode === "light" ? "dark" : "light";
    applyTheme(themeForMode(next));
  };

  const [query, setQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);

  const searchRef = useRef<HTMLDivElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setNotifOpen(false);
    setProfileOpen(false);
    setSearchOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!user) return;
    let active = true;
    const loadNotifs = async () => {
      try {
        const res = await authApi.notifications();
        if (!active) return;
        setNotifications(res.notifications ?? []);
        setUnreadCount(res.unread_count ?? 0);
      } catch {
        /* ignore transient errors */
      }
    };
    loadNotifs();
    const timer = window.setInterval(loadNotifs, 45_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [user]);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      const target = e.target as Node;
      if (searchRef.current && !searchRef.current.contains(target)) setSearchOpen(false);
      if (notifRef.current && !notifRef.current.contains(target)) setNotifOpen(false);
      if (profileRef.current && !profileRef.current.contains(target)) setProfileOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const searchResults = useMemo(() => {
    const allowed = SEARCHABLE_ROUTES.filter((r) => !r.module || hasModule(r.module));
    const q = query.trim().toLowerCase();
    if (!q) return allowed.slice(0, 7);
    return allowed.filter(
      (r) => r.label.toLowerCase().includes(q) || r.group.toLowerCase().includes(q),
    );
  }, [query, hasModule]);

  const initials = useMemo(() => {
    if (!user?.full_name) return "CK";
    return user.full_name
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((s) => s[0]?.toUpperCase())
      .join("");
  }, [user?.full_name]);

  const handleMarkRead = async (id: string) => {
    try {
      await authApi.markNotificationRead(id);
      setNotifications((prev) => prev.map((n) => (n.id === id ? { ...n, is_read: true } : n)));
      setUnreadCount((c) => Math.max(0, c - 1));
    } catch {
      /* ignore */
    }
  };

  const handleSignOut = () => {
    setProfileOpen(false);
    requestLogout();
  };

  return (
    <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-line bg-sidebar px-3 sm:px-5">
      <div className="flex min-w-0 flex-1 items-center gap-2.5">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="cursor-pointer rounded-md border border-line bg-panel p-1.5 text-muted hover:text-ink lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>

        {/* Compact mobile brand mark */}
        <span className="flex items-center gap-1.5 text-sm font-semibold text-ink lg:hidden">
          <ShieldCheck className="h-4 w-4 text-cyan" />
          CyberCraK
        </span>

        {/* Global permission-filtered search */}
        <div ref={searchRef} className="relative hidden w-full max-w-xs md:block">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-faint" />
          <input
            value={query}
            onFocus={() => setSearchOpen(true)}
            onChange={(e) => {
              setQuery(e.target.value);
              setSearchOpen(true);
            }}
            placeholder="Search modules…"
            aria-label="Search modules"
            className="w-full rounded-md border border-line bg-surface py-1.5 pr-3 pl-8 text-xs text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
          />
          {searchOpen && (
            <div className="absolute top-full left-0 z-50 mt-1 w-full overflow-hidden rounded-lg border border-line-strong bg-raised shadow-xl">
              {searchResults.length === 0 ? (
                <div className="px-3 py-2.5 text-xs text-faint">No matching modules.</div>
              ) : (
                searchResults.map((r) => (
                  <button
                    key={r.to}
                    type="button"
                    onClick={() => {
                      navigate(r.to);
                      setQuery("");
                      setSearchOpen(false);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between px-3 py-2 text-left text-xs transition hover:bg-ink/5"
                  >
                    <span className="font-medium text-ink">{r.label}</span>
                    <span className="text-[10.5px] text-faint">{r.group}</span>
                  </button>
                ))
              )}
            </div>
          )}
        </div>
      </div>

      {/* Highly visible DEMO MODE / LIVE MODE selector */}
      <div
        role="group"
        aria-label="Data environment mode"
        className="inline-flex shrink-0 items-center rounded-md border border-line bg-surface p-0.5 text-[11px] font-medium"
      >
        <button
          type="button"
          onClick={() => setMode("DEMO")}
          className={cn(
            "cursor-pointer rounded px-2.5 py-1 transition",
            mode === "DEMO"
              ? "bg-warn/18 text-warn font-semibold"
              : "text-muted hover:text-ink",
          )}
        >
          Demo Mode
        </button>
        <button
          type="button"
          onClick={() => setMode("LIVE")}
          className={cn(
            "cursor-pointer rounded px-2.5 py-1 transition",
            mode === "LIVE"
              ? "bg-ok/18 text-ok font-semibold"
              : "text-muted hover:text-ink",
          )}
        >
          Live Mode
        </button>
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {onOpenTour && (
          <button
            type="button"
            onClick={onOpenTour}
            title="Replay quick walkthrough"
            className="hidden cursor-pointer items-center gap-1 rounded-md border border-line bg-panel px-2 py-1.5 text-[11px] font-medium text-muted transition hover:text-ink xl:inline-flex"
          >
            <HelpCircle className="h-3.5 w-3.5" />
            Guide
          </button>
        )}

        <button
          type="button"
          onClick={toggleTheme}
          aria-label="Toggle color theme"
          className="cursor-pointer rounded-md border border-line bg-panel p-1.5 text-muted transition hover:text-ink"
        >
          {theme.mode === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </button>

        {/* Notifications */}
        <div ref={notifRef} className="relative">
          <button
            type="button"
            onClick={() => setNotifOpen((v) => !v)}
            aria-label="Notifications"
            className="relative cursor-pointer rounded-md border border-line bg-panel p-1.5 text-muted transition hover:text-ink"
          >
            <Bell className="h-3.5 w-3.5" />
            {unreadCount > 0 && (
              <span className="absolute -top-1 -right-1 grid h-3.5 min-w-3.5 place-items-center rounded-full bg-crit px-0.5 text-[9px] font-semibold text-white">
                {unreadCount > 9 ? "9+" : unreadCount}
              </span>
            )}
          </button>
          {notifOpen && (
            <div className="absolute top-full right-0 z-50 mt-1.5 w-80 overflow-hidden rounded-lg border border-line-strong bg-raised shadow-xl">
              <div className="flex items-center justify-between border-b border-line px-3.5 py-2.5">
                <span className="text-xs font-semibold text-ink">Notifications</span>
                <span className="text-[10.5px] text-faint">{unreadCount} unread</span>
              </div>
              <div className="max-h-72 overflow-y-auto">
                {notifications.length === 0 ? (
                  <div className="px-4 py-6 text-center text-xs text-faint">
                    No live alerts recorded.
                  </div>
                ) : (
                  notifications.slice(0, 8).map((n) => (
                    <button
                      key={n.id}
                      type="button"
                      onClick={() => !n.is_read && handleMarkRead(n.id)}
                      className={cn(
                        "block w-full cursor-pointer border-b border-line/60 px-3.5 py-2.5 text-left text-xs transition hover:bg-ink/5",
                        !n.is_read && "bg-cyan/5",
                      )}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="font-medium text-ink">{n.title}</span>
                        {!n.is_read && <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan" />}
                      </div>
                      {n.body && <p className="mt-0.5 line-clamp-2 text-[11px] text-muted">{n.body}</p>}
                      <p className="mt-1 text-[10px] text-faint">
                        {new Date(n.created_at).toLocaleString()}
                      </p>
                    </button>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {hasModule("settings") && (
          <button
            type="button"
            onClick={() => navigate("/settings")}
            aria-label="Settings"
            className="hidden cursor-pointer rounded-md border border-line bg-panel p-1.5 text-muted transition hover:text-ink sm:inline-flex"
          >
            <Settings className="h-3.5 w-3.5" />
          </button>
        )}

        {/* User profile menu */}
        <div ref={profileRef} className="relative">
          <button
            type="button"
            onClick={() => setProfileOpen((v) => !v)}
            className="flex cursor-pointer items-center gap-2 rounded-md border border-line bg-panel px-2 py-1 text-left transition hover:border-line-strong"
          >
            <span className="grid h-6 w-6 place-items-center rounded bg-brand/20 text-[10px] font-semibold text-highlight">
              {initials}
            </span>
            <span className="hidden max-w-[120px] leading-tight sm:block">
              <span className="block truncate text-[11.5px] font-medium text-ink">
                {user?.full_name ?? "User"}
              </span>
              <span className="block truncate text-[10px] text-faint">
                {user?.role_label ?? "User"}
              </span>
            </span>
          </button>

          {profileOpen && (
            <div className="absolute top-full right-0 z-50 mt-1.5 w-56 overflow-hidden rounded-lg border border-line-strong bg-raised py-1 shadow-xl">
              <div className="border-b border-line px-3.5 py-2.5">
                <div className="truncate text-xs font-semibold text-ink">{user?.full_name}</div>
                <div className="truncate text-[11px] text-faint">{user?.email}</div>
                <div className="mt-1 text-[10.5px] font-medium text-cyan">{user?.role_label}</div>
              </div>
              {hasModule("user_management") && (
                <button
                  type="button"
                  onClick={() => {
                    navigate("/admin/users");
                    setProfileOpen(false);
                  }}
                  className="flex w-full cursor-pointer items-center gap-2 px-3.5 py-2 text-xs text-ink hover:bg-ink/5"
                >
                  <Users className="h-3.5 w-3.5 text-muted" />
                  User Management
                </button>
              )}
              {hasModule("settings") && (
                <button
                  type="button"
                  onClick={() => {
                    navigate("/settings");
                    setProfileOpen(false);
                  }}
                  className="flex w-full cursor-pointer items-center gap-2 px-3.5 py-2 text-xs text-ink hover:bg-ink/5"
                >
                  <Settings className="h-3.5 w-3.5 text-muted" />
                  Settings
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  navigate("/help");
                  setProfileOpen(false);
                }}
                className="flex w-full cursor-pointer items-center gap-2 px-3.5 py-2 text-xs text-ink hover:bg-ink/5"
              >
                <HelpCircle className="h-3.5 w-3.5 text-muted" />
                Help &amp; Support
              </button>
              <div className="my-1 border-t border-line" />
              <button
                type="button"
                onClick={handleSignOut}
                className="flex w-full cursor-pointer items-center gap-2 px-3.5 py-2 text-xs font-medium text-crit hover:bg-crit/10"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
