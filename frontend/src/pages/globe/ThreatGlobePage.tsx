import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  ChevronDown,
  ChevronUp,
  Crosshair,
  ExternalLink,
  Globe2,
  Info,
  Layers,
  Link2,
  MapPin,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { ThreatGlobe3D, type ThreatGlobeHandle } from "../../components/globe/ThreatGlobe3D";
import { Badge, RiskBadge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { ProgressBar } from "../../components/ui/Feedback";
import { useToast } from "../../components/ui/Toast";
import { useDataMode } from "../../context/DataModeContext";
import {
  globeApi,
  type GeoLookupResult,
  type GlobeCountryAggregate,
  type GlobeEventCategory,
  type GlobeMode,
  type GlobeStatistics,
  type GlobeThreatEvent,
} from "../../services/globeApi";
import { cn, relativeTime } from "../../lib/utils";

const CATEGORY_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "ALL", label: "All Categories" },
  { value: "ip_intel", label: "Suspicious IPs" },
  { value: "email_phishing", label: "Email Indicators" },
  { value: "sms_threat", label: "SMS Threats" },
  { value: "caller_reputation", label: "Caller Intel" },
  { value: "endpoint_alert", label: "Endpoint Alerts" },
  { value: "correlated_incident", label: "Correlated Incidents" },
];

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "text-crit border-crit/35 bg-crit/10",
  HIGH: "text-warn border-warn/35 bg-warn/10",
  MEDIUM: "text-warn border-warn/25 bg-warn/5",
  LOW: "text-cyan border-cyan/30 bg-cyan/10",
};

const CATEGORY_LEGEND: Array<{ category: GlobeEventCategory; label: string; shape: string }> = [
  { category: "ip_intel", label: "Suspicious IP", shape: "Pin" },
  { category: "email_phishing", label: "Email", shape: "Diamond" },
  { category: "sms_threat", label: "SMS", shape: "Pyramid" },
  { category: "caller_reputation", label: "Caller", shape: "Ring" },
  { category: "endpoint_alert", label: "Endpoint", shape: "Hex" },
  { category: "correlated_incident", label: "Incident", shape: "Spire" },
];

export function ThreatGlobePage() {
  const toast = useToast();
  const { mode: globalMode, setMode: setGlobalMode } = useDataMode();
  const globeRef = useRef<ThreatGlobeHandle | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);

  const mode: GlobeMode = globalMode;
  const setMode = useCallback((next: GlobeMode) => setGlobalMode(next), [setGlobalMode]);
  const [category, setCategory] = useState("ALL");
  const [severity, setSeverity] = useState("ALL");
  const [timeRange, setTimeRange] = useState("all");
  const [includeHistorical, setIncludeHistorical] = useState(true);
  const [search, setSearch] = useState("");
  const [autoRotate, setAutoRotate] = useState(true);
  const [showArcs, setShowArcs] = useState(true);
  const [dockOpen, setDockOpen] = useState(true);
  const [isFullscreen, setIsFullscreen] = useState(false);

  const [events, setEvents] = useState<GlobeThreatEvent[]>([]);
  const [stats, setStats] = useState<GlobeStatistics | null>(null);
  const [countries, setCountries] = useState<GlobeCountryAggregate[]>([]);
  const [selected, setSelected] = useState<GlobeThreatEvent | null>(null);
  const [hovered, setHovered] = useState<GlobeThreatEvent | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sseStatus, setSseStatus] = useState<"CONNECTED" | "CONNECTING" | "DISCONNECTED">("CONNECTING");
  const [simulating, setSimulating] = useState(false);

  const [lookupIp, setLookupIp] = useState("");
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupResult, setLookupResult] = useState<GeoLookupResult | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    const filters = {
      mode,
      category,
      severity,
      time_range: timeRange,
      include_historical: includeHistorical,
      search,
      limit: 150,
    };
    try {
      const [evRes, stRes, coRes] = await Promise.all([
        globeApi.events(filters),
        globeApi.statistics(filters),
        globeApi.countries(filters),
      ]);
      setEvents(evRes.events);
      setStats(stRes);
      setCountries(coRes.countries);
      setSelected((prev) =>
        prev && evRes.events.some((e) => e.event_id === prev.event_id) ? prev : null,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load threat globe data.");
    } finally {
      setLoading(false);
    }
  }, [mode, category, severity, timeRange, includeHistorical, search]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadData();
    }, 150);
    return () => window.clearTimeout(timer);
  }, [loadData]);

  // Real-time SSE stream isolated strictly by mode
  useEffect(() => {
    setSseStatus("CONNECTING");
    const es = new EventSource(globeApi.liveStreamUrl(mode), { withCredentials: true });

    es.addEventListener("connected", () => {
      setSseStatus("CONNECTED");
    });

    es.addEventListener("globe_event", (msg: MessageEvent) => {
      try {
        const incoming = JSON.parse(msg.data) as GlobeThreatEvent;
        if (mode === "LIVE" && incoming.is_demo) return;
        setEvents((prev) => {
          if (prev.some((e) => e.event_id === incoming.event_id)) return prev;
          return [incoming, ...prev];
        });
        setStats((prev) =>
          prev
            ? {
                ...prev,
                total_events: prev.total_events + 1,
                high_risk_alerts:
                  prev.high_risk_alerts +
                  (incoming.severity === "HIGH" || incoming.severity === "CRITICAL" ? 1 : 0),
                endpoint_alerts:
                  prev.endpoint_alerts + (incoming.event_category === "endpoint_alert" ? 1 : 0),
                correlated_incidents:
                  prev.correlated_incidents +
                  (incoming.event_category === "correlated_incident" ? 1 : 0),
                last_updated_at: incoming.created_at,
              }
            : prev,
        );
        toast.info(
          mode === "DEMO" ? "Demo event received" : "Live threat mapped",
          `${incoming.title} · ${[incoming.city, incoming.country].filter(Boolean).join(", ") || "Approximate"}`,
        );
      } catch {
        // Ignore malformed SSE payload
      }
    });

    es.onerror = () => {
      setSseStatus("DISCONNECTED");
    };

    return () => {
      es.close();
    };
  }, [mode, toast]);

  // Fullscreen listener
  useEffect(() => {
    const onFsChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement));
    };
    document.addEventListener("fullscreenchange", onFsChange);
    return () => document.removeEventListener("fullscreenchange", onFsChange);
  }, []);

  const toggleFullscreen = async () => {
    const el = stageRef.current;
    if (!el) return;
    try {
      if (!document.fullscreenElement) await el.requestFullscreen();
      else await document.exitFullscreen();
    } catch {
      toast.warning("Fullscreen unavailable", "Your browser blocked fullscreen mode.");
    }
  };

  const handleSelectEvent = useCallback((ev: GlobeThreatEvent) => {
    setSelected(ev);
    globeRef.current?.focusLocation(ev.latitude, ev.longitude, 3.8);
  }, []);

  const handleCountryFocus = (c: GlobeCountryAggregate) => {
    globeRef.current?.focusLocation(c.latitude, c.longitude, 3.9);
  };

  const handleSimulateDemo = async () => {
    if (mode !== "DEMO") return;
    setSimulating(true);
    try {
      const ev = await globeApi.triggerDemoEvent();
      setSelected(ev);
      globeRef.current?.focusLocation(ev.latitude, ev.longitude, 4.0);
    } catch (err) {
      toast.error("Simulation failed", err instanceof Error ? err.message : "Error");
    } finally {
      setSimulating(false);
    }
  };

  const handleIpLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lookupIp.trim()) return;
    setLookupLoading(true);
    setLookupResult(null);
    try {
      const res = await globeApi.geolocateIp(lookupIp.trim());
      setLookupResult(res);
      if (res.status === "OK" && res.latitude != null && res.longitude != null) {
        globeRef.current?.focusLocation(res.latitude, res.longitude, 3.7);
      }
    } catch (err) {
      toast.error("Lookup failed", err instanceof Error ? err.message : "Error");
    } finally {
      setLookupLoading(false);
    }
  };

  const maxCatCount = Math.max(1, ...(stats?.category_distribution.map((c) => c.count) ?? [1]));

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow="Global Command Center · 3D Geospatial Intelligence"
        title="Real-Time 3D Threat Intelligence Globe"
        subtitle="Interactive Three.js Earth powered by Natural Earth borders, approximate IP geolocation, and live CyberKill cross-channel telemetry."
        meta={
          <>
            <Badge tone={mode === "DEMO" ? "warn" : "ok"}>
              {mode === "DEMO" ? "DEMO MODE · SYNTHETIC" : "LIVE MODE · VERIFIED STREAM"}
            </Badge>
            <Badge tone={sseStatus === "CONNECTED" ? "cyan" : sseStatus === "CONNECTING" ? "warn" : "crit"}>
              <Radio className="h-3 w-3" />
              SSE: {sseStatus}
            </Badge>
            <span className="text-[11px] text-faint">
              Updated:{" "}
              {stats?.last_updated_at
                ? new Date(stats.last_updated_at).toLocaleTimeString()
                : "No events received yet"}
            </span>
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-lg border border-line bg-canvas p-0.5 text-xs">
              <button
                onClick={() => setMode("DEMO")}
                className={cn(
                  "cursor-pointer rounded-md px-3 py-1 font-medium transition",
                  mode === "DEMO" ? "bg-warn/20 text-warn" : "text-muted hover:text-ink",
                )}
              >
                Demo Mode
              </button>
              <button
                onClick={() => setMode("LIVE")}
                className={cn(
                  "cursor-pointer rounded-md px-3 py-1 font-medium transition",
                  mode === "LIVE" ? "bg-ok/20 text-ok" : "text-muted hover:text-ink",
                )}
              >
                Live Mode
              </button>
            </div>
            {mode === "DEMO" && (
              <Button variant="secondary" size="sm" onClick={handleSimulateDemo} loading={simulating}>
                <Sparkles className="h-3.5 w-3.5 text-warn" />
                Simulate Arrival
              </Button>
            )}
            <Button variant="secondary" size="sm" onClick={() => void loadData()} loading={loading}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
          </div>
        }
      />

      {/* Mode Transparency Notice */}
      <div
        className={cn(
          "flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2 text-xs",
          mode === "DEMO"
            ? "border-warn/30 bg-warn/10 text-warn"
            : "border-cyan/30 bg-cyan/5 text-muted",
        )}
      >
        <div className="flex items-center gap-2">
          <Info className="h-4 w-4 shrink-0 text-cyan" />
          <span>
            {mode === "DEMO" ? (
              <>
                <strong className="text-ink">Demo Sandbox Active:</strong> Showing clearly labeled synthetic events across 6 intelligence channels. Never mixed with Live Mode records.
              </>
            ) : (
              <>
                <strong className="text-ink">Live Mode Active:</strong> Displays only verified real-time events with valid coordinates.{" "}
                {stats?.geolocation_provider.configured
                  ? `IPinfo geolocation active (${stats.geolocation_provider.cached_entries} cached).`
                  : "Server-side IP geolocation is not yet configured (add IPINFO_TOKEN in Settings > Secrets)."}
              </>
            )}
          </span>
        </div>
        <span className="text-[11px] text-faint">IP geolocation is city-level approximate only.</span>
      </div>

      {/* Compact Live KPI Strip (calculated exclusively from backend /api/globe/statistics) */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
        <div className="glass-card rounded-xl p-3.5">
          <p className="text-[10px] font-medium uppercase tracking-wider text-muted">Total Events</p>
          <p className="tnum mt-1 text-2xl font-semibold text-ink">{stats?.total_events ?? 0}</p>
          <p className="mt-0.5 text-[10px] text-faint">{stats?.active_arcs ?? 0} active arcs</p>
        </div>
        <div className="glass-card rounded-xl p-3.5">
          <p className="text-[10px] font-medium uppercase tracking-wider text-muted">High-Risk Alerts</p>
          <p className="tnum mt-1 text-2xl font-semibold text-crit">{stats?.high_risk_alerts ?? 0}</p>
          <p className="mt-0.5 text-[10px] text-faint">{stats?.critical_alerts ?? 0} critical severity</p>
        </div>
        <div className="glass-card rounded-xl p-3.5">
          <p className="text-[10px] font-medium uppercase tracking-wider text-muted">Countries Observed</p>
          <p className="tnum mt-1 text-2xl font-semibold text-cyan">{stats?.countries_observed ?? 0}</p>
          <p className="mt-0.5 text-[10px] text-faint">approximate origins</p>
        </div>
        <div className="glass-card rounded-xl p-3.5">
          <p className="text-[10px] font-medium uppercase tracking-wider text-muted">Endpoint Alerts</p>
          <p className="tnum mt-1 text-2xl font-semibold text-warn">{stats?.endpoint_alerts ?? 0}</p>
          <p className="mt-0.5 text-[10px] text-faint">ESM telemetry linked</p>
        </div>
        <div className="glass-card rounded-xl p-3.5 col-span-2 sm:col-span-1">
          <p className="text-[10px] font-medium uppercase tracking-wider text-muted">Correlated Incidents</p>
          <p className="tnum mt-1 text-2xl font-semibold text-ink">{stats?.correlated_incidents ?? 0}</p>
          <p className="mt-0.5 text-[10px] text-faint">multi-channel fused</p>
        </div>
      </div>

      {/* Main Command-Center Stage: 3D Globe + Activity Feed */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* 3D Globe Viewport Container (solid/rgba overlays — zero backdrop-filter over WebGL) */}
        <div
          ref={stageRef}
          className={cn(
            "relative overflow-hidden rounded-2xl border border-line bg-[#030814] xl:col-span-8",
            isFullscreen ? "h-screen w-screen rounded-none border-0" : "h-[540px] sm:h-[600px]",
          )}
        >
          <ThreatGlobe3D
            ref={globeRef}
            events={events}
            selectedEventId={selected?.event_id ?? null}
            autoRotate={autoRotate}
            showArcs={showArcs}
            onSelectEvent={handleSelectEvent}
            onHoverEvent={setHovered}
          />

          {/* Minimal Top-Left Corner Label */}
          <div className="pointer-events-none absolute top-3 left-3 flex flex-wrap items-center gap-2">
            <div className="rounded-lg border border-line/80 bg-[#061022]/90 px-2.5 py-1 text-[11px] font-medium text-ink">
              <span className="text-cyan">Earth 3D</span> · {events.length} plotted indicator{events.length === 1 ? "" : "s"}
            </div>
            {hovered && (
              <div className="rounded-lg border border-cyan/40 bg-[#061022]/95 px-2.5 py-1 text-[11px] text-ink">
                <span className="font-semibold text-cyan">{hovered.category_label}</span>
                {" · "}
                {[hovered.city, hovered.country].filter(Boolean).join(", ") || "Approximate"}
                {" · "}
                <span className="font-mono">{hovered.severity}</span>
              </div>
            )}
          </div>

          {/* Minimal Top-Right Fullscreen Button */}
          <div className="absolute top-3 right-3 flex items-center gap-1.5">
            <button
              onClick={toggleFullscreen}
              title={isFullscreen ? "Exit fullscreen" : "Fullscreen globe"}
              className="cursor-pointer rounded-lg border border-line/80 bg-[#061022]/90 p-2 text-muted transition hover:border-cyan/60 hover:text-cyan"
            >
              {isFullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </button>
          </div>

          {/* Error / Empty Overlay */}
          {error ? (
            <div className="pointer-events-none absolute inset-0 flex items-center justify-center p-6">
              <div className="rounded-xl border border-crit/40 bg-[#081224]/95 px-5 py-4 text-center">
                <ShieldAlert className="mx-auto h-6 w-6 text-crit" />
                <p className="mt-1.5 text-xs font-semibold text-ink">Unable to load threat events</p>
                <p className="mt-0.5 text-[11px] text-muted">{error}</p>
              </div>
            </div>
          ) : (
            !loading &&
            events.length === 0 && (
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center p-6">
                <div className="max-w-sm rounded-xl border border-line bg-[#061022]/92 px-5 py-4 text-center">
                  <Globe2 className="mx-auto h-7 w-7 text-cyan" />
                  <p className="mt-2 text-xs font-semibold text-ink">
                    {mode === "LIVE"
                      ? "No live geolocated threat events yet"
                      : "No demo events match your current filters"}
                  </p>
                  <p className="mt-1 text-[11px] text-muted">
                    {mode === "LIVE"
                      ? "Live Mode never generates synthetic markers. Ingest verified events via /api/v1/events/ingest or switch to Demo Mode to explore the globe."
                      : "Try clearing the search query or broadening category/severity filters."}
                  </p>
                </div>
              </div>
            )
          )}

          {/* Sleek Collapsible Bottom Control Dock (Zero Mid-Screen Occlusion) */}
          <div className="pointer-events-none absolute inset-x-0 bottom-3 flex flex-col items-center px-3">
            <button
              onClick={() => setDockOpen((v) => !v)}
              className="pointer-events-auto mb-1 inline-flex cursor-pointer items-center gap-1 rounded-t-lg border border-b-0 border-line/80 bg-[#061022]/92 px-3 py-1 text-[10px] font-medium text-muted transition hover:text-cyan"
            >
              {dockOpen ? <ChevronDown className="h-3 w-3" /> : <ChevronUp className="h-3 w-3" />}
              {dockOpen ? "Hide Controls" : "Show Controls"}
            </button>

            {dockOpen && (
              <div className="pointer-events-auto flex w-full max-w-[920px] flex-wrap items-center justify-center gap-1.5 rounded-xl border border-line/80 bg-[#061022]/92 p-2 text-[11px]">
                <button
                  onClick={() => setAutoRotate((v) => !v)}
                  className={cn(
                    "inline-flex cursor-pointer items-center gap-1 rounded-lg border px-2.5 py-1.5 transition",
                    autoRotate
                      ? "border-cyan/50 bg-cyan/15 text-cyan"
                      : "border-line bg-canvas/80 text-muted hover:text-ink",
                  )}
                >
                  {autoRotate ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
                  Rotate
                </button>
                <button
                  onClick={() => globeRef.current?.zoomIn()}
                  title="Zoom in"
                  className="cursor-pointer rounded-lg border border-line bg-canvas/80 p-1.5 text-muted hover:border-cyan/50 hover:text-ink"
                >
                  <ZoomIn className="h-3.5 w-3.5" />
                </button>
                <button
                  onClick={() => globeRef.current?.zoomOut()}
                  title="Zoom out"
                  className="cursor-pointer rounded-lg border border-line bg-canvas/80 p-1.5 text-muted hover:border-cyan/50 hover:text-ink"
                >
                  <ZoomOut className="h-3.5 w-3.5" />
                </button>
                <button
                  onClick={() => globeRef.current?.resetView()}
                  title="Reset view"
                  className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-line bg-canvas/80 px-2 py-1.5 text-muted hover:border-cyan/50 hover:text-ink"
                >
                  <RotateCcw className="h-3 w-3" />
                  Reset
                </button>
                <button
                  onClick={() => setShowArcs((v) => !v)}
                  className={cn(
                    "inline-flex cursor-pointer items-center gap-1 rounded-lg border px-2 py-1.5 transition",
                    showArcs
                      ? "border-cyan/45 bg-cyan/15 text-cyan"
                      : "border-line bg-canvas/80 text-muted hover:text-ink",
                  )}
                >
                  <Layers className="h-3 w-3" />
                  Arcs
                </button>

                <div className="relative flex-1 min-w-[140px] max-w-[200px]">
                  <Search className="pointer-events-none absolute top-1/2 left-2 h-3 w-3 -translate-y-1/2 text-faint" />
                  <input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="City, country, IP..."
                    className="w-full rounded-lg border border-line bg-canvas/90 py-1 pr-2 pl-6 text-[11px] text-ink outline-none focus:border-cyan"
                  />
                </div>

                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  className="rounded-lg border border-line bg-canvas/90 px-2 py-1 text-[11px] text-ink outline-none"
                >
                  {CATEGORY_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>

                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                  className="rounded-lg border border-line bg-canvas/90 px-2 py-1 text-[11px] text-ink outline-none"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>

                <select
                  value={timeRange}
                  onChange={(e) => setTimeRange(e.target.value)}
                  className="rounded-lg border border-line bg-canvas/90 px-2 py-1 text-[11px] text-ink outline-none"
                >
                  <option value="all">All Time</option>
                  <option value="1h">Last 1h</option>
                  <option value="24h">Last 24h</option>
                  <option value="7d">Last 7d</option>
                  <option value="30d">Last 30d</option>
                </select>

                <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-line bg-canvas/80 px-2 py-1 text-[11px] text-muted">
                  <input
                    type="checkbox"
                    checked={includeHistorical}
                    onChange={(e) => setIncludeHistorical(e.target.checked)}
                    className="accent-cyan"
                  />
                  Historical
                </label>
              </div>
            )}
          </div>
        </div>

        {/* Right Rail: Location Detail Drawer OR Real-Time Global Activity Feed */}
        <div className="flex h-[540px] flex-col gap-3 sm:h-[600px] xl:col-span-4">
          {selected ? (
            <SectionCard
              className="flex h-full flex-col overflow-hidden"
              title={selected.title}
              subtitle={`${selected.event_id} · ${selected.category_label}`}
              icon={<Crosshair className="h-4 w-4 text-cyan" />}
              action={
                <button
                  onClick={() => setSelected(null)}
                  className="cursor-pointer rounded p-1 text-muted hover:bg-ink/5 hover:text-ink"
                  aria-label="Close event details"
                >
                  <X className="h-4 w-4" />
                </button>
              }
              bodyClassName="flex-1 overflow-y-auto space-y-3 text-xs"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <RiskBadge level={selected.severity} />
                <Badge tone={selected.is_demo ? "warn" : "ok"}>
                  {selected.is_demo ? "DEMO SYNTHETIC" : selected.data_state}
                </Badge>
                <Badge tone="neutral">{selected.status}</Badge>
                <Badge tone="cyan">{Math.round(selected.risk_score)}/100 Risk</Badge>
              </div>

              <p className="leading-relaxed text-muted">{selected.summary}</p>

              <dl className="divide-y divide-line/60 rounded-xl border border-line bg-canvas/50">
                {[
                  ["Indicator", selected.indicator],
                  ["IP Address", selected.ip_address || "Not directly IP-based"],
                  [
                    "Approx. Location",
                    [selected.city, selected.region, selected.country].filter(Boolean).join(", ") || "Unknown",
                  ],
                  [
                    "Coordinates",
                    `${selected.latitude.toFixed(4)}°, ${selected.longitude.toFixed(4)}° (${selected.geo_precision})`,
                  ],
                  ["ISP / Org", selected.organization || selected.isp || "Unavailable"],
                  ["ASN", selected.asn || "Unavailable"],
                  ["Confidence", `${Math.round(selected.confidence_level * 100)}%`],
                  ["Source", selected.detection_source],
                  ["Timestamp", new Date(selected.created_at).toLocaleString()],
                ].map(([label, val]) => (
                  <div key={label} className="flex items-start justify-between gap-2 px-3 py-2">
                    <dt className="shrink-0 text-faint">{label}</dt>
                    <dd className="text-right font-mono text-[11px] text-ink break-all">{val}</dd>
                  </div>
                ))}
              </dl>

              {/* Cross-Channel Correlation Evidence */}
              {(selected.related_endpoint_id ||
                selected.related_incident_id ||
                selected.correlated_evidence.length > 0) && (
                <div className="space-y-2 rounded-xl border border-cyan/25 bg-cyan/5 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-semibold text-cyan">
                      <Link2 className="h-3.5 w-3.5" />
                      Cross-Channel Correlation
                    </span>
                    <Badge tone={selected.correlation_status === "CONFIRMED" ? "crit" : "warn"}>
                      {selected.correlation_status.replace(/_/g, " ")}
                    </Badge>
                  </div>
                  <div className="flex flex-wrap gap-2 text-[11px]">
                    {selected.related_endpoint_id && (
                      <Badge tone="brand">Endpoint: {selected.related_endpoint_id}</Badge>
                    )}
                    {selected.related_incident_id && (
                      <Badge tone="crit">Incident: {selected.related_incident_id}</Badge>
                    )}
                  </div>
                  {selected.correlated_evidence.map((ev, idx) => (
                    <div key={idx} className="rounded-lg border border-line/60 bg-canvas/70 p-2">
                      <div className="flex items-center justify-between gap-1 text-[10px]">
                        <span className="font-semibold text-ink">{ev.channel}</span>
                        <span className={ev.relation_type === "CONFIRMED" ? "text-crit" : "text-warn"}>
                          {ev.relation_type.replace(/_/g, " ")} · {Math.round(ev.confidence * 100)}%
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-muted">{ev.summary}</p>
                      <p className="mt-0.5 font-mono text-[10px] text-faint">Ref: {ev.source_id}</p>
                    </div>
                  ))}
                </div>
              )}

              {/* Recommended Defensive Action */}
              <div className="rounded-xl border border-ok/25 bg-ok/5 p-3">
                <p className="font-semibold text-ok">Recommended Defensive Action</p>
                <p className="mt-1 leading-relaxed text-muted">{selected.recommended_action}</p>
              </div>

              <div className="rounded-lg border border-line bg-canvas/40 px-2.5 py-2 text-[10.5px] text-faint">
                {selected.geo_note}
              </div>

              <Link to={selected.module_route} className="block">
                <Button variant="primary" size="sm" className="w-full justify-center">
                  Open in {selected.category_label} Console
                  <ExternalLink className="h-3.5 w-3.5" />
                </Button>
              </Link>
            </SectionCard>
          ) : (
            <SectionCard
              className="flex h-full flex-col overflow-hidden"
              title="Global Threat Activity Feed"
              subtitle={`Click any event to focus the 3D globe · ${events.length} items`}
              icon={<Activity className="h-4 w-4 text-cyan" />}
              bodyClassName="flex-1 overflow-y-auto p-2 space-y-1.5"
            >
              {loading && events.length === 0 ? (
                <p className="py-12 text-center text-xs text-muted">Loading threat activity...</p>
              ) : events.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center p-6 text-center">
                  <MapPin className="h-7 w-7 text-faint" />
                  <p className="mt-2 text-xs font-medium text-ink">No geolocated events</p>
                  <p className="mt-1 text-[11px] text-muted">
                    {mode === "LIVE"
                      ? "Waiting for verified live telemetry from CyberKill modules."
                      : "Adjust your filters or simulate a demo arrival."}
                  </p>
                </div>
              ) : (
                events.map((ev) => (
                  <button
                    key={ev.event_id}
                    onClick={() => handleSelectEvent(ev)}
                    className="w-full cursor-pointer rounded-xl border border-line/70 bg-canvas/55 p-3 text-left transition hover:border-cyan/50 hover:bg-canvas"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={cn(
                          "rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold",
                          SEVERITY_COLORS[ev.severity],
                        )}
                      >
                        {ev.severity}
                      </span>
                      <span className="text-[10px] text-faint">{relativeTime(ev.created_at)}</span>
                    </div>
                    <p className="mt-1.5 truncate text-xs font-semibold text-ink">{ev.title}</p>
                    <div className="mt-1 flex items-center justify-between gap-2 text-[10.5px] text-muted">
                      <span className="truncate">{ev.category_label}</span>
                      <span className="shrink-0 font-mono text-cyan">
                        {[ev.city, ev.country_code || ev.country].filter(Boolean).join(", ") || "Approx."}
                      </span>
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-[10px] text-faint">
                      <span>{ev.status}</span>
                      <span className="font-mono">{ev.indicator}</span>
                    </div>
                  </button>
                ))
              )}
            </SectionCard>
          )}
        </div>
      </div>

      {/* Bottom Analytical Row: Category Distribution, Observed Countries, IP Lookup Tool */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <SectionCard
          title="Threat Category Distribution"
          subtitle="Calculated dynamically from active mode records"
          icon={<Layers className="h-4 w-4 text-cyan" />}
        >
          <div className="space-y-2.5 text-xs">
            {(stats?.category_distribution ?? []).map((item) => (
              <div key={item.category}>
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-ink">{item.label}</span>
                  <span className="tnum font-mono text-muted">{item.count}</span>
                </div>
                <ProgressBar
                  value={item.count / maxCatCount}
                  tone={item.category === "correlated_incident" ? "crit" : item.category === "endpoint_alert" ? "warn" : "ok"}
                  className="mt-1"
                  label={`${item.label} count`}
                />
              </div>
            ))}
          </div>
          <div className="mt-4 flex flex-wrap gap-1.5 border-t border-line/60 pt-3">
            {CATEGORY_LEGEND.map((l) => (
              <span
                key={l.category}
                className="rounded border border-line bg-canvas/60 px-2 py-0.5 font-mono text-[10px] text-faint"
              >
                {l.label}: {l.shape}
              </span>
            ))}
          </div>
        </SectionCard>

        <SectionCard
          title="Countries with Observed Indicators"
          subtitle="Click a country to rotate and focus the 3D globe"
          icon={<Globe2 className="h-4 w-4 text-cyan" />}
          bodyClassName="max-h-[260px] overflow-y-auto space-y-1.5"
        >
          {countries.length === 0 ? (
            <p className="py-8 text-center text-xs text-muted">No country indicators in {mode} mode.</p>
          ) : (
            countries.map((c) => (
              <button
                key={c.country}
                onClick={() => handleCountryFocus(c)}
                className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg border border-line/70 bg-canvas/50 px-3 py-2 text-left text-xs transition hover:border-cyan/50"
              >
                <div className="min-w-0">
                  <p className="truncate font-medium text-ink">
                    {c.country} {c.country_code ? <span className="font-mono text-[10px] text-faint">({c.country_code})</span> : null}
                  </p>
                  <p className="text-[10px] text-faint">Top: {c.top_category}</p>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  {c.high_risk_count > 0 && <Badge tone="crit">{c.high_risk_count} high</Badge>}
                  <span className="tnum font-mono text-cyan">{c.event_count}</span>
                </div>
              </button>
            ))
          )}
        </SectionCard>

        <SectionCard
          title="Server-Side IP Geolocation Lookup"
          subtitle="Cached & validated via configured backend provider (no client keys)"
          icon={<Crosshair className="h-4 w-4 text-cyan" />}
        >
          <form onSubmit={handleIpLookup} className="space-y-2.5 text-xs">
            <div className="flex gap-2">
              <input
                value={lookupIp}
                onChange={(e) => setLookupIp(e.target.value)}
                placeholder="Enter public IPv4/IPv6 (e.g. 8.8.8.8)"
                className="min-w-0 flex-1 rounded-lg border border-line bg-canvas px-3 py-2 text-xs text-ink outline-none focus:border-cyan"
              />
              <Button type="submit" variant="primary" size="sm" loading={lookupLoading}>
                Locate
              </Button>
            </div>
            {lookupResult && (
              <div
                className={cn(
                  "rounded-lg border p-3 text-[11px]",
                  lookupResult.status === "OK"
                    ? "border-ok/30 bg-ok/10 text-ink"
                    : "border-warn/30 bg-warn/10 text-warn",
                )}
              >
                <div className="flex items-center justify-between gap-2 font-semibold">
                  <span>{lookupResult.ip_address}</span>
                  <span className="font-mono text-[10px]">
                    {lookupResult.status}
                    {lookupResult.cached ? " · CACHED" : ""}
                  </span>
                </div>
                {lookupResult.status === "OK" && (
                  <p className="mt-1 text-muted">
                    {[lookupResult.city, lookupResult.region, lookupResult.country].filter(Boolean).join(", ")} ·{" "}
                    {lookupResult.latitude?.toFixed(3)}, {lookupResult.longitude?.toFixed(3)}
                    {lookupResult.asn ? ` · ${lookupResult.asn}` : ""}
                  </p>
                )}
                <p className="mt-1 text-[10.5px] text-faint">{lookupResult.note}</p>
              </div>
            )}
            <p className="text-[10.5px] leading-relaxed text-faint">
              Private, loopback, and invalid IPs are automatically rejected. Email addresses and phone numbers are never plotted without a verified network indicator.
            </p>
          </form>
        </SectionCard>
      </div>
    </div>
  );
}
