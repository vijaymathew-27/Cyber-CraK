import { useEffect, useRef, useState, type ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { cn } from "../../lib/utils";
import { FirstLoginWalkthrough } from "../ui/InfoTip";
import { useAuth } from "../auth/AuthContext";
import { useDataMode } from "../../context/DataModeContext";
import { useSystemTransition } from "../motion/SystemTransitionContext";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

export function AppShell({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const { mode, environmentLabel } = useDataMode();
  const { phase } = useSystemTransition();
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem("ck.sidebar.collapsed") === "1";
    } catch {
      return false;
    }
  });
  const [mobileOpen, setMobileOpen] = useState(false);
  const [tourOpen, setTourOpen] = useState(false);
  const location = useLocation();
  const mainRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!user) return;
    const key = `ck.tour.seen.${user.id}`;
    try {
      if (!localStorage.getItem(key)) {
        setTourOpen(true);
      }
    } catch {
      /* ignore storage errors */
    }
  }, [user?.id]);

  const closeTour = () => {
    setTourOpen(false);
    if (user) {
      try {
        localStorage.setItem(`ck.tour.seen.${user.id}`, "1");
      } catch {
        /* ignore */
      }
    }
  };

  useEffect(() => {
    mainRef.current?.focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
  }, [location.pathname]);

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("ck.sidebar.collapsed", next ? "1" : "0");
      } catch {
        /* storage may be unavailable */
      }
      return next;
    });
  };

  return (
    <div className="relative min-h-dvh bg-canvas">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[200] focus:rounded-md focus:bg-brand focus:px-3 focus:py-2 focus:text-xs focus:text-on-brand"
      >
        Skip to main content
      </a>
      <Sidebar
        collapsed={collapsed}
        onToggle={toggleCollapsed}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />
      <div
        className={cn(
          "relative flex min-h-dvh flex-col transition-[padding] duration-200",
          collapsed ? "lg:pl-[68px]" : "lg:pl-[252px]",
        )}
      >
        <div className={cn(phase === "assembling" && "ck-shell-assemble-header", phase === "shutting_down" && "ck-shell-collapse-header")}>
          <Topbar onOpenMobileNav={() => setMobileOpen(true)} onOpenTour={() => setTourOpen(true)} />

          {/* Subtle permanent environment indicator */}
          <div
            className={cn(
              "flex items-center justify-between border-b px-4 py-1.5 text-[11px] font-medium sm:px-6",
              mode === "DEMO"
                ? "border-warn/20 bg-warn/[0.06] text-warn"
                : "border-ok/20 bg-ok/[0.06] text-ok",
            )}
          >
            <span className="flex items-center gap-2 tracking-wide">
              <span className={cn("h-1.5 w-1.5 rounded-full", mode === "DEMO" ? "bg-warn" : "bg-ok")} />
              {environmentLabel}
            </span>
            <span className="hidden text-[10.5px] font-normal text-muted sm:inline">
              {mode === "DEMO"
                ? "Coherent illustrative records for exploration — never mixed with live systems"
                : "Showing only verified records from configured backend integrations"}
            </span>
          </div>
        </div>

        <main
          id="main-content"
          ref={mainRef}
          tabIndex={-1}
          className={cn(
            "mx-auto w-full max-w-[1480px] flex-1 px-4 py-5 outline-none sm:px-6 sm:py-6",
            phase === "assembling" && "ck-shell-assemble-main",
            phase === "shutting_down" && "ck-shell-collapse-main",
          )}
        >
          <div key={location.pathname} className="animate-fade-in">
            {children}
          </div>
        </main>
        <footer className="border-t border-line px-6 py-3.5">
          <div className="mx-auto flex max-w-[1480px] flex-col items-start justify-between gap-1 text-[11px] text-faint sm:flex-row sm:items-center">
            <span>CyberCraK Security Operations Platform</span>
            <span>{mode === "DEMO" ? "Demo Environment (Synthetic Data)" : "Live Environment (Connected Sources)"}</span>
          </div>
        </footer>
      </div>
      <FirstLoginWalkthrough open={tourOpen} onClose={closeTour} />
    </div>
  );
}
