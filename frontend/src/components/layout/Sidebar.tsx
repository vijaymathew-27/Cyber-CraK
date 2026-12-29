import { useEffect, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  LogOut,
  ShieldCheck,
  X,
} from "lucide-react";
import { cn } from "../../lib/utils";
import { useAuth } from "../auth/AuthContext";
import { useSystemTransition } from "../motion/SystemTransitionContext";
import { PRIMARY_NAV, type NavGroupItem, type NavLeafItem } from "./navigation";

interface SidebarProps {
  collapsed: boolean;
  onToggle: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({ collapsed, onToggle, mobileOpen, onCloseMobile }: SidebarProps) {
  const { user, hasModule } = useAuth();
  const { phase, requestLogout } = useSystemTransition();
  const location = useLocation();

  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({
    "threat-intel": true,
    "endpoint-security": true,
  });

  // Auto-expand the group containing the active route
  useEffect(() => {
    for (const entry of PRIMARY_NAV) {
      if (entry.kind === "group") {
        const matches = entry.children.some(
          (c) => location.pathname === c.to || (c.to !== "/" && location.pathname.startsWith(`${c.to}/`)),
        );
        if (matches) {
          setOpenGroups((prev) => ({ ...prev, [entry.id]: true }));
        }
      }
    }
  }, [location.pathname]);

  const toggleGroup = (id: string) => {
    setOpenGroups((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleLogout = () => {
    onCloseMobile();
    requestLogout();
  };

  const isLeafVisible = (item: NavLeafItem) => {
    if (!item.module) return true;
    return hasModule(item.module);
  };

  const visibleEntries = PRIMARY_NAV.map((entry) => {
    if (entry.kind === "link") {
      // Hide Dashboard link only if zero modules assigned
      if (entry.to === "/" && user && user.modules.length === 0) return null;
      return isLeafVisible(entry) ? entry : null;
    }
    if (entry.module && !hasModule(entry.module)) return null;
    const kids = entry.children.filter(isLeafVisible);
    if (kids.length === 0) return null;
    return { ...entry, children: kids };
  }).filter(Boolean) as (NavLeafItem & { kind: "link" } | (NavGroupItem & { kind: "group" }))[];

  const renderContent = (compact: boolean) => (
    <div className="flex h-full flex-col">
      {/* Brand header */}
      <div
        className={cn(
          "flex h-16 shrink-0 items-center border-b border-line/80 px-3",
          compact ? "justify-center" : "justify-between",
        )}
      >
        <NavLink
          to={user && user.modules.length > 0 ? "/" : "/no-access"}
          onClick={onCloseMobile}
          className="flex items-center gap-2.5 overflow-hidden"
        >
          <span className="grid h-9 w-9 shrink-0 place-items-center rounded-xl border border-cyan/35 bg-cyan/10 text-cyan">
            <ShieldCheck className="h-5 w-5" />
          </span>
          {!compact && (
            <div className="min-w-0 leading-tight">
              <div className="truncate text-sm font-semibold tracking-tight text-ink">
                CyberCraK
              </div>
              <div className="truncate font-mono text-[10px] text-faint">
                SECURITY PLATFORM
              </div>
            </div>
          )}
        </NavLink>

        {!compact && (
          <button
            type="button"
            onClick={onToggle}
            aria-label="Collapse sidebar"
            className="hidden cursor-pointer rounded-md p-1.5 text-faint hover:bg-ink/5 hover:text-ink lg:inline-flex"
          >
            <ChevronLeft className="h-4 w-4" />
          </button>
        )}

        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="cursor-pointer rounded-md p-1.5 text-faint hover:bg-ink/5 hover:text-ink lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {compact && (
        <div className="hidden justify-center border-b border-line/60 py-2 lg:flex">
          <button
            type="button"
            onClick={onToggle}
            aria-label="Expand sidebar"
            className="cursor-pointer rounded-md p-1.5 text-faint hover:bg-ink/5 hover:text-ink"
          >
            <ChevronRight className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Navigation */}
      <nav className="flex-1 space-y-1 overflow-y-auto px-2.5 py-3" aria-label="Main navigation">
        {visibleEntries.map((entry) => {
          if (entry.kind === "link") {
            const Icon = entry.icon;
            return (
              <NavLink
                key={entry.to}
                to={entry.to}
                end={entry.to === "/"}
                onClick={onCloseMobile}
                title={compact ? entry.label : undefined}
                className={({ isActive }) =>
                  cn(
                    "group flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium transition",
                    compact && "justify-center px-2",
                    isActive
                      ? "bg-cyan/12 text-cyan ring-1 ring-cyan/25"
                      : "text-muted hover:bg-ink/5 hover:text-ink",
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                {!compact && <span className="truncate">{entry.label}</span>}
              </NavLink>
            );
          }

          const GroupIcon = entry.icon;
          const isOpen = Boolean(openGroups[entry.id]);
          const hasActiveChild = entry.children.some(
            (c) => location.pathname === c.to || (c.to !== "/esm" && location.pathname.startsWith(`${c.to}/`)),
          );

          if (compact) {
            const first = entry.children[0];
            return (
              <NavLink
                key={entry.id}
                to={first.to}
                onClick={onCloseMobile}
                title={entry.label}
                className={cn(
                  "flex items-center justify-center rounded-lg px-2 py-2 text-xs transition",
                  hasActiveChild
                    ? "bg-cyan/12 text-cyan ring-1 ring-cyan/25"
                    : "text-muted hover:bg-ink/5 hover:text-ink",
                )}
              >
                <GroupIcon className="h-4 w-4 shrink-0" />
              </NavLink>
            );
          }

          return (
            <div key={entry.id} className="space-y-0.5">
              <button
                type="button"
                onClick={() => toggleGroup(entry.id)}
                aria-expanded={isOpen}
                className={cn(
                  "flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-xs font-medium transition",
                  hasActiveChild
                    ? "text-ink"
                    : "text-muted hover:bg-ink/5 hover:text-ink",
                )}
              >
                <span className="flex min-w-0 items-center gap-2.5">
                  <GroupIcon className={cn("h-4 w-4 shrink-0", hasActiveChild && "text-cyan")} />
                  <span className="truncate">{entry.label}</span>
                </span>
                <ChevronDown
                  className={cn(
                    "h-3.5 w-3.5 shrink-0 text-faint transition-transform duration-150",
                    !isOpen && "-rotate-90",
                  )}
                />
              </button>

              {isOpen && (
                <div className="ml-3.5 space-y-0.5 border-l border-line/80 pl-2.5">
                  {entry.children.map((child) => {
                    const ChildIcon = child.icon;
                    return (
                      <NavLink
                        key={child.to}
                        to={child.to}
                        end={child.to === "/esm"}
                        onClick={onCloseMobile}
                        className={({ isActive }) =>
                          cn(
                            "flex items-center gap-2 rounded-md px-2 py-1.5 text-[11.5px] font-medium transition",
                            isActive
                              ? "bg-cyan/12 text-cyan"
                              : "text-muted hover:bg-ink/5 hover:text-ink",
                          )
                        }
                      >
                        <ChildIcon className="h-3.5 w-3.5 shrink-0" />
                        <span className="truncate">{child.label}</span>
                      </NavLink>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </nav>

      {/* Account & Logout footer */}
      <div className="shrink-0 border-t border-line/80 p-2.5">
        {!compact && user && (
          <div className="mb-2 rounded-lg border border-line/70 bg-surface/60 px-2.5 py-2">
            <div className="truncate text-xs font-semibold text-ink">{user.full_name}</div>
            <div className="truncate text-[10px] text-faint">{user.role_label}</div>
          </div>
        )}
        <button
          type="button"
          onClick={handleLogout}
          title="Sign out"
          className={cn(
            "flex w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-xs font-medium text-muted transition hover:bg-crit/10 hover:text-crit",
            compact && "justify-center px-2",
          )}
        >
          <LogOut className="h-4 w-4 shrink-0" />
          {!compact && <span>Sign Out</span>}
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop sidebar */}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 hidden border-r border-line bg-panel/95 transition-[width] duration-200 lg:block",
          collapsed ? "w-[68px]" : "w-[252px]",
          phase === "assembling" && "ck-shell-assemble-sidebar",
          phase === "shutting_down" && "ck-shell-collapse-sidebar",
        )}
      >
        {renderContent(collapsed)}
      </aside>

      {/* Mobile overlay drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <button
            type="button"
            aria-label="Close menu backdrop"
            onClick={onCloseMobile}
            className="fixed inset-0 bg-canvas/75 backdrop-blur-xs"
          />
          <aside className="relative z-10 h-dvh w-[270px] border-r border-line-strong bg-panel shadow-2xl">
            {renderContent(false)}
          </aside>
        </div>
      )}
    </>
  );
}
