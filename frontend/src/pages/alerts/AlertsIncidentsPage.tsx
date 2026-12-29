import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, Download, RefreshCw, ShieldAlert, Siren, X } from "lucide-react";
import { useDataMode } from "../../context/DataModeContext";
import { DEMO_INCIDENTS, type DemoIncidentRecord } from "../../data/demoEnvironment";
import { apiRequest } from "../../services/http";
import { InfoTip } from "../../components/ui/InfoTip";
import { Button } from "../../components/ui/Button";
import { useAuth } from "../../components/auth/AuthContext";
import { useToast } from "../../components/ui/Toast";

interface LiveIncident {
  id: string;
  risk_level: string;
  risk_score: number;
  status: string;
  summary: string;
  notes?: string[];
  created_at: string;
}

const SEV_COLOR: Record<string, string> = {
  CRITICAL: "text-crit",
  HIGH: "text-orange-400",
  MEDIUM: "text-warn",
  MODERATE: "text-warn",
  LOW: "text-ok",
};

export function AlertsIncidentsPage() {
  const { isDemo } = useDataMode();
  const { isReadOnly } = useAuth();
  const toast = useToast();

  const [demoItems, setDemoItems] = useState<DemoIncidentRecord[]>(DEMO_INCIDENTS);
  const [liveIncidents, setLiveIncidents] = useState<LiveIncident[]>([]);
  const [loading, setLoading] = useState(false);

  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState<"date" | "severity">("date");
  const [selectedDemo, setSelectedDemo] = useState<DemoIncidentRecord | null>(DEMO_INCIDENTS[0]);
  const [newNote, setNewNote] = useState("");

  const loadLive = async () => {
    setLoading(true);
    try {
      const data = await apiRequest<LiveIncident[]>("/intelligence/incidents");
      setLiveIncidents(Array.isArray(data) ? data : []);
    } catch (err) {
      toast.error("Could not load live incidents", err instanceof Error ? err.message : undefined);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!isDemo) loadLive();
  }, [isDemo]);

  const severityRank: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, MODERATE: 2, LOW: 1 };

  const filteredDemo = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...demoItems]
      .filter((i) => {
        if (severityFilter !== "ALL" && i.severity !== severityFilter) return false;
        if (statusFilter !== "ALL" && i.status !== statusFilter) return false;
        if (!q) return true;
        return `${i.id} ${i.title} ${i.event_source} ${i.summary}`.toLowerCase().includes(q);
      })
      .sort((a, b) =>
        sortBy === "severity"
          ? (severityRank[b.severity] ?? 0) - (severityRank[a.severity] ?? 0)
          : b.detected_at.localeCompare(a.detected_at),
      );
  }, [demoItems, search, severityFilter, statusFilter, sortBy]);

  const filteredLive = useMemo(() => {
    const q = search.trim().toLowerCase();
    return liveIncidents.filter((i) => {
      if (severityFilter !== "ALL" && i.risk_level.toUpperCase() !== severityFilter) return false;
      if (statusFilter !== "ALL" && i.status.toUpperCase() !== statusFilter) return false;
      if (!q) return true;
      return `${i.id} ${i.summary} ${i.status}`.toLowerCase().includes(q);
    });
  }, [liveIncidents, search, severityFilter, statusFilter]);

  const updateDemoStatus = (id: string, status: DemoIncidentRecord["status"]) => {
    setDemoItems((prev) => prev.map((i) => (i.id === id ? { ...i, status } : i)));
    setSelectedDemo((prev) => (prev && prev.id === id ? { ...prev, status } : prev));
    toast.success("Demo incident updated", `${id} set to ${status} (synthetic session only).`);
  };

  const addDemoNote = () => {
    if (!selectedDemo || !newNote.trim()) return;
    const note = newNote.trim();
    setDemoItems((prev) =>
      prev.map((i) => (i.id === selectedDemo.id ? { ...i, notes: [...i.notes, note] } : i)),
    );
    setSelectedDemo((prev) => (prev ? { ...prev, notes: [...prev.notes, note] } : prev));
    setNewNote("");
  };

  const updateLiveStatus = async (id: string, status: string) => {
    try {
      await apiRequest(`/intelligence/report/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: { status, note: `Status updated to ${status}` },
      });
      toast.success("Incident updated", `${id} marked ${status}.`);
      await loadLive();
    } catch (err) {
      toast.error("Update failed", err instanceof Error ? err.message : undefined);
    }
  };

  const exportCsv = () => {
    const rows = isDemo
      ? [
          ["ID", "Title", "Source", "Severity", "Status", "Detected"],
          ...filteredDemo.map((i) => [i.id, `"${i.title}"`, `"${i.event_source}"`, i.severity, i.status, i.detected_at]),
        ]
      : [
          ["ID", "Severity", "Status", "Summary", "Created"],
          ...filteredLive.map((i) => [i.id, i.risk_level, i.status, `"${i.summary}"`, i.created_at]),
        ];
    const blob = new Blob([rows.map((r) => r.join(",")).join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cybercrak-${isDemo ? "demo" : "live"}-incidents.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight text-ink">
            <Siren className="h-5 w-5 text-cyan" />
            Incident Management
            <InfoTip text="Provides a place to investigate and track security problems with evidence, timelines, notes, and recommended response steps." />
          </h1>
          <p className="mt-1 text-xs text-muted">
            Provides a place to investigate and track security problems from detection through resolution.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={exportCsv}>
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </Button>
          {!isDemo && (
            <Button variant="ghost" size="sm" onClick={loadLive} disabled={loading}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          )}
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search incident ID, title, or source…"
          className="min-w-[220px] flex-1 rounded-md border border-line bg-surface px-3 py-2 text-xs text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
        />
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-md border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
        >
          <option value="ALL">All severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-md border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
        >
          <option value="ALL">All statuses</option>
          <option value="OPEN">Open</option>
          <option value="INVESTIGATING">Investigating</option>
          <option value="CONTAINED">Contained</option>
          <option value="RESOLVED">Resolved</option>
        </select>
        {isDemo && (
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as "date" | "severity")}
            className="rounded-md border border-line bg-surface px-3 py-2 text-xs text-ink focus:border-cyan focus:outline-none"
          >
            <option value="date">Sort: Most recent</option>
            <option value="severity">Sort: Highest severity</option>
          </select>
        )}
      </div>

      {isDemo ? (
        <div className="grid gap-4 lg:grid-cols-12">
          {/* Table */}
          <div className="overflow-hidden rounded-lg border border-line bg-panel lg:col-span-7">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-line bg-surface text-[10.5px] font-medium uppercase tracking-wider text-faint">
                  <tr>
                    <th className="px-4 py-3">Incident</th>
                    <th className="px-3 py-3">Source</th>
                    <th className="px-3 py-3">Severity</th>
                    <th className="px-3 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Detected</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {filteredDemo.map((inc) => {
                    const active = selectedDemo?.id === inc.id;
                    return (
                      <tr
                        key={inc.id}
                        onClick={() => setSelectedDemo(inc)}
                        className={`cursor-pointer transition ${
                          active ? "bg-raised" : "hover:bg-ink/[0.02]"
                        }`}
                      >
                        <td className="px-4 py-3">
                          <div className="font-mono text-[10.5px] text-faint">{inc.id}</div>
                          <div className="font-medium text-ink">{inc.title}</div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 text-muted">{inc.event_source}</td>
                        <td className={`whitespace-nowrap px-3 py-3 font-medium ${SEV_COLOR[inc.severity]}`}>
                          {inc.severity}
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 text-muted">{inc.status}</td>
                        <td className="whitespace-nowrap px-4 py-3 text-right text-faint tnum">
                          {new Date(inc.detected_at).toLocaleDateString()}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Investigation Detail Panel */}
          <div className="rounded-lg border border-line bg-panel p-5 lg:col-span-5">
            {selectedDemo ? (
              <div className="space-y-4">
                <div className="flex items-start justify-between gap-2 border-b border-line pb-3">
                  <div>
                    <div className="flex items-center gap-2 text-[11px]">
                      <span className="font-mono text-faint">{selectedDemo.id}</span>
                      <span className={`font-medium ${SEV_COLOR[selectedDemo.severity]}`}>
                        {selectedDemo.severity}
                      </span>
                      <span className="text-muted">· {selectedDemo.status}</span>
                    </div>
                    <h2 className="mt-1 text-base font-semibold text-ink">{selectedDemo.title}</h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedDemo(null)}
                    aria-label="Close detail panel"
                    className="cursor-pointer rounded p-1 text-faint hover:text-ink"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <p className="text-xs leading-relaxed text-muted">{selectedDemo.summary}</p>

                {!isReadOnly && (
                  <div className="flex flex-wrap gap-1.5">
                    {(["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED"] as const).map((st) => (
                      <button
                        key={st}
                        type="button"
                        onClick={() => updateDemoStatus(selectedDemo.id, st)}
                        className={`cursor-pointer rounded border px-2.5 py-1 text-[11px] font-medium transition ${
                          selectedDemo.status === st
                            ? "border-cyan/50 bg-cyan/15 text-cyan"
                            : "border-line bg-surface text-muted hover:text-ink"
                        }`}
                      >
                        {st}
                      </button>
                    ))}
                  </div>
                )}

                <div>
                  <h3 className="text-[11px] font-semibold uppercase tracking-wider text-faint">
                    Associated Indicators
                  </h3>
                  <div className="mt-2 space-y-1.5">
                    {selectedDemo.associated_indicators.map((ind, idx) => (
                      <div key={idx} className="flex items-center justify-between gap-2 border-b border-line/60 pb-1.5 text-xs">
                        <span className="font-mono text-[11px] text-highlight">{ind.value}</span>
                        <span className="shrink-0 text-[10.5px] text-faint">{ind.channel}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 className="text-[11px] font-semibold uppercase tracking-wider text-faint">
                    Evidence
                  </h3>
                  <div className="mt-2 space-y-1.5">
                    {selectedDemo.evidence.map((ev, idx) => (
                      <div key={idx} className="rounded bg-surface px-3 py-2 text-xs">
                        <div className="flex items-center justify-between">
                          <span className="font-medium text-ink">{ev.source}</span>
                          <span className={ev.relation === "CONFIRMED" ? "text-[10.5px] text-ok" : "text-[10.5px] text-warn"}>
                            {ev.relation === "CONFIRMED" ? "Confirmed" : "Possible"}
                          </span>
                        </div>
                        <p className="mt-0.5 text-[11.5px] text-muted">{ev.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 className="text-[11px] font-semibold uppercase tracking-wider text-faint">
                    Timeline
                  </h3>
                  <div className="mt-2 space-y-2 border-l border-line pl-3 text-xs">
                    {selectedDemo.timeline.map((t, idx) => (
                      <div key={idx}>
                        <div className="text-[10.5px] text-faint">{t.time} · {t.actor}</div>
                        <div className="text-muted">{t.event}</div>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 className="text-[11px] font-semibold uppercase tracking-wider text-faint">
                    Recommended Response
                  </h3>
                  <ul className="mt-2 space-y-1 text-xs text-muted">
                    {selectedDemo.recommended_response.map((r) => (
                      <li key={r}>• {r}</li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h3 className="text-[11px] font-semibold uppercase tracking-wider text-faint">
                    Investigation Notes
                  </h3>
                  <ul className="mt-2 space-y-1 text-xs text-muted">
                    {selectedDemo.notes.map((n, idx) => (
                      <li key={idx}>— {n}</li>
                    ))}
                  </ul>
                  {!isReadOnly && (
                    <div className="mt-2 flex gap-2">
                      <input
                        value={newNote}
                        onChange={(e) => setNewNote(e.target.value)}
                        placeholder="Add analyst note…"
                        className="flex-1 rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs text-ink focus:border-cyan focus:outline-none"
                      />
                      <Button variant="secondary" size="sm" onClick={addDemoNote}>
                        Add
                      </Button>
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="py-14 text-center text-xs text-faint">
                Select an incident from the table to inspect evidence, timeline, and recommended actions.
              </div>
            )}
          </div>
        </div>
      ) : loading ? (
        <div className="rounded-lg border border-line bg-panel p-8 text-center text-xs text-muted">
          Loading live incidents…
        </div>
      ) : filteredLive.length === 0 ? (
        <div className="rounded-lg border border-dashed border-line-strong bg-panel p-10 text-center">
          <ShieldAlert className="mx-auto h-7 w-7 text-faint" />
          <p className="mt-3 text-sm font-semibold text-ink">No live incidents recorded yet</p>
          <p className="mx-auto mt-1 max-w-md text-xs text-muted">
            Live Mode displays only verified incidents created by real backend checks and endpoint agents. Switch to Demo Mode in the header to explore sample investigations.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filteredLive.map((inc) => (
            <div key={inc.id} className="rounded-lg border border-line bg-panel p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono text-faint">{inc.id}</span>
                    <span className={`font-medium ${SEV_COLOR[inc.risk_level.toUpperCase()] ?? "text-warn"}`}>
                      {inc.risk_level}
                    </span>
                    <span className="text-muted">· {inc.status}</span>
                  </div>
                  <p className="mt-1 text-xs text-ink">{inc.summary}</p>
                </div>
                {!isReadOnly && inc.status !== "RESOLVED" && (
                  <Button variant="primary" size="sm" onClick={() => updateLiveStatus(inc.id, "RESOLVED")}>
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Resolve
                  </Button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
