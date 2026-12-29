import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

export type PlatformDataMode = "DEMO" | "LIVE";

interface DataModeContextValue {
  mode: PlatformDataMode;
  isDemo: boolean;
  isLive: boolean;
  setMode: (next: PlatformDataMode) => void;
  toggleMode: () => void;
  environmentLabel: string;
  lastSyncedAt: string;
  markSynced: () => void;
}

const STORAGE_KEY = "cyberkill.platform.datamode.v1";

const DataModeContext = createContext<DataModeContextValue | null>(null);

export function DataModeProvider({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<PlatformDataMode>(() => {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "LIVE" || saved === "DEMO") return saved;
    } catch {
      /* ignore storage errors */
    }
    return "DEMO";
  });

  const [lastSyncedAt, setLastSyncedAt] = useState<string>("2026-12-29T10:30:00Z");

  const setMode = useCallback((next: PlatformDataMode) => {
    setModeState(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
      // Keep ESM preference synchronized with global mode
      window.localStorage.setItem("cyberkill.esm.mode.v1", next);
    } catch {
      /* ignore storage errors */
    }
    setLastSyncedAt(new Date().toISOString());
  }, []);

  const toggleMode = useCallback(() => {
    setMode(mode === "DEMO" ? "LIVE" : "DEMO");
  }, [mode, setMode]);

  const markSynced = useCallback(() => {
    setLastSyncedAt(new Date().toISOString());
  }, []);

  const value = useMemo<DataModeContextValue>(
    () => ({
      mode,
      isDemo: mode === "DEMO",
      isLive: mode === "LIVE",
      setMode,
      toggleMode,
      environmentLabel:
        mode === "DEMO"
          ? "DEMO ENVIRONMENT – SYNTHETIC DATA"
          : "LIVE ENVIRONMENT – CONNECTED DATA SOURCES",
      lastSyncedAt,
      markSynced,
    }),
    [mode, setMode, toggleMode, lastSyncedAt, markSynced],
  );

  return <DataModeContext.Provider value={value}>{children}</DataModeContext.Provider>;
}

export function useDataMode(): DataModeContextValue {
  const ctx = useContext(DataModeContext);
  if (!ctx) throw new Error("useDataMode must be used inside <DataModeProvider>");
  return ctx;
}
