import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowUpDown,
  ChevronRight,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import { cn, formatDateTime } from "../../lib/utils";
import type { Severity } from "../../data/demoEnvironment";

export interface IntelColumn<T> {
  key: string;
  label: string;
  align?: "left" | "right";
  sortValue?: (row: T) => string | number;
  render: (row: T) => React.ReactNode;
}

export interface IntelSummaryMetric {
  label: string;
  value: string | number;
  hint?: string;
  tone?: "default" | "crit" | "warn" | "cyan" | "ok";
}

interface DemoIntelBrowserProps<T extends { id: string; detected_at: string }> {
  datasetLabel: string;
  rows: T[];
  metrics: IntelSummaryMetric[];
  columns: IntelColumn<T>[];
  searchPlaceholder: string;
  searchText: (row: T) => string;
  severityOf: (row: T) => Severity;
  categoryLabel: string;
  categoryOf: (row: T) => string;
  linkedIncidentOf?: (row: T) => string | null;
  renderDetail: (row: T) => React.ReactNode;
  onInspectInAnalyzer?: (row: T) => void;
  inspectLabel?: string;
}

const SEV_TEXT: Record<Severity, string> = {
  CRITICAL: "text-crit",
  HIGH: "text-warn",
  MEDIUM: "text-amber-300",
  LOW: "text-ok",
};

const SEV_DOT: Record<Severity, string> = {
  CRITICAL: "bg-crit",
  HIGH: "bg-warn",
  MEDIUM: "bg-amber-300",
  LOW: "bg-ok",
};

const SEV_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export function DemoIntelBrowser<T extends { id: string; detected_at: string }>({
  datasetLabel,
  rows,
  metrics,
  columns,
  searchPlaceholder,
  searchText,
  severityOf,
  categoryLabel,
  categoryOf,
  linkedIncidentOf,
  renderDetail,
  onInspectInAnalyzer,
  inspectLabel = "Open in analyzer",
}: DemoIntelBrowserProps<T>) {
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<"ALL" | Severity>("ALL");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [sortKey, setSortKey] = useState<string>("detected_at");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [selectedId, setSelectedId] = useState<string | null>(rows[0]?.id ?? null);

  const categories = useMemo(
    () => Array.from(new Set(rows.map(categoryOf))).sort(),
    [rows, categoryOf],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = rows.filter((row) => {
      if (severityFilter !== "ALL" && severityOf(row) !== severityFilter) return false;
      if (categoryFilter !== "ALL" && categoryOf(row) !== categoryFilter) return false;
      if (q && !searchText(row).toLowerCase().includes(q)) return false;
      return true;
    });

    const col = columns.find((c) => c.key === sortKey);
    return [...list].sort((a, b) => {
      let av: string | number;
      let bv: string | number;
      if (sortKey === "severity") {
        av = SEV_RANK[severityOf(a)];
        bv = SEV_RANK[severityOf(b)];
      } else if (sortKey === "detected_at") {
        av = Date.parse(a.detected_at) || 0;
        bv = Date.parse(b.detected_at) || 0;
      } else if (col?.sortValue) {
        av = col.sortValue(a);
        bv = col.sortValue(b);
      } else {
        av = a.id;
        bv = b.id;
      }
      if (av < bv) return sortDir === "asc" ? -1 : 1;
      if (av > bv) return sortDir === "asc" ? 1 : -1;
      return 0;
    });
  }, [rows, query, severityFilter, categoryFilter, sortKey, sortDir, columns, severityOf, categoryOf, searchText]);

  const selected = useMemo(
    () => filtered.find((r) => r.id === selectedId) ?? rows.find((r) => r.id === selectedId) ?? null,
    [filtered, rows, selectedId],
  );

  const toggleSort = (key: string) => {
    if (sortKey === key) setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setSortKey(key);
      setSortDir("desc");
    }
  };

  return (
    <div className="space-y-4">
      {/* Summary KPIs */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {metrics.map((m) => (
          <div key={m.label} className="rounded-lg border border-line bg-panel px-4 py-3">
            <p className="text-[11px] font-medium text-muted">{m.label}</p>
            <p
              className={cn(
                "tnum mt-1 text-2xl font-semibold tracking-tight",
                m.tone === "crit"
                  ? "text-crit"
                  : m.tone === "warn"
                    ? "text-warn"
                    : m.tone === "cyan"
                      ? "text-cyan"
                      : m.tone === "ok"
                        ? "text-ok"
                        : "text-ink",
              )}
            >
              {m.value}
            </p>
            {m.hint && <p className="mt-0.5 text-[10.5px] text-faint">{m.hint}</p>}
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-line bg-panel px-3.5 py-2.5">
        <div className="relative min-w-[220px] flex-1 max-w-sm">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-faint" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={searchPlaceholder}
            className="w-full rounded-md border border-line bg-canvas py-1.5 pr-3 pl-8 text-xs text-ink placeholder:text-faint focus:border-cyan focus:outline-none"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as "ALL" | Severity)}
            aria-label="Filter by severity"
            className="rounded-md border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink focus:border-cyan focus:outline-none"
          >
            <option value="ALL">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            aria-label={`Filter by ${categoryLabel}`}
            className="rounded-md border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink focus:border-cyan focus:outline-none"
          >
            <option value="ALL">All {categoryLabel}</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
          <span className="tnum text-[11px] text-faint">
            {filtered.length} of {rows.length} · Synthetic
          </span>
        </div>
      </div>

      {/* Table + Detail Split */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="overflow-hidden rounded-lg border border-line bg-panel xl:col-span-8">
          <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
            <p className="text-xs font-semibold text-ink">{datasetLabel}</p>
            <span className="text-[10.5px] text-faint">Click a row to inspect full analysis</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[620px] border-collapse text-left">
              <thead>
                <tr className="border-b border-line bg-canvas/70">
                  {columns.map((col) => (
                    <th
                      key={col.key}
                      className={cn(
                        "px-3.5 py-2 text-[10px] font-semibold tracking-wider text-faint uppercase",
                        col.align === "right" && "text-right",
                      )}
                    >
                      {col.sortValue ? (
                        <button
                          type="button"
                          onClick={() => toggleSort(col.key)}
                          className={cn(
                            "inline-flex cursor-pointer items-center gap-1 hover:text-ink",
                            col.align === "right" && "ml-auto",
                          )}
                        >
                          {col.label}
                          <ArrowUpDown className="h-2.5 w-2.5 opacity-60" />
                        </button>
                      ) : (
                        col.label
                      )}
                    </th>
                  ))}
                  <th className="px-3.5 py-2 text-[10px] font-semibold tracking-wider text-faint uppercase">
                    <button
                      type="button"
                      onClick={() => toggleSort("severity")}
                      className="inline-flex cursor-pointer items-center gap-1 hover:text-ink"
                    >
                      Severity
                      <ArrowUpDown className="h-2.5 w-2.5 opacity-60" />
                    </button>
                  </th>
                  <th className="px-3.5 py-2 text-[10px] font-semibold tracking-wider text-faint uppercase">
                    <button
                      type="button"
                      onClick={() => toggleSort("detected_at")}
                      className="inline-flex cursor-pointer items-center gap-1 hover:text-ink"
                    >
                      Detected
                      <ArrowUpDown className="h-2.5 w-2.5 opacity-60" />
                    </button>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {filtered.map((row) => {
                  const sev = severityOf(row);
                  const active = selected?.id === row.id;
                  return (
                    <tr
                      key={row.id}
                      onClick={() => setSelectedId(row.id)}
                      className={cn(
                        "cursor-pointer transition-colors",
                        active ? "bg-cyan/[0.07]" : "hover:bg-canvas/50",
                      )}
                    >
                      {columns.map((col) => (
                        <td
                          key={col.key}
                          className={cn(
                            "px-3.5 py-2.5 text-xs text-ink align-top",
                            col.align === "right" && "text-right",
                          )}
                        >
                          {col.render(row)}
                        </td>
                      ))}
                      <td className="px-3.5 py-2.5 align-top">
                        <span className={cn("inline-flex items-center gap-1.5 text-[11px] font-medium", SEV_TEXT[sev])}>
                          <span className={cn("h-1.5 w-1.5 rounded-full", SEV_DOT[sev])} />
                          {sev}
                        </span>
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-[10.5px] text-muted align-top whitespace-nowrap">
                        {formatDateTime(row.detected_at)}
                      </td>
                    </tr>
                  );
                })}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={columns.length + 2} className="px-4 py-10 text-center text-xs text-muted">
                      No synthetic records match your current search or filter criteria.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Detail Inspector */}
        <div className="rounded-lg border border-line bg-panel xl:col-span-4">
          {selected ? (
            <div className="flex h-full flex-col">
              <div className="flex items-start justify-between gap-2 border-b border-line px-4 py-3">
                <div className="min-w-0">
                  <p className="font-mono text-[10.5px] text-cyan">
                    {selected.id} · DEMO RECORD
                  </p>
                  <p className="mt-0.5 text-xs font-semibold text-ink">
                    Analysis details
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedId(null)}
                  className="cursor-pointer rounded p-1 text-faint hover:bg-canvas hover:text-ink"
                  aria-label="Close detail panel"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
              <div className="flex-1 space-y-3.5 p-4 text-xs">
                {renderDetail(selected)}

                {linkedIncidentOf && linkedIncidentOf(selected) && (
                  <Link
                    to="/incidents"
                    className="flex items-center justify-between rounded-md border border-line bg-canvas/70 px-3 py-2 text-[11px] text-ink transition hover:border-cyan/50"
                  >
                    <span className="flex items-center gap-2">
                      <ShieldAlert className="h-3.5 w-3.5 text-warn" />
                      Linked incident:{" "}
                      <span className="font-mono text-cyan">{linkedIncidentOf(selected)}</span>
                    </span>
                    <ChevronRight className="h-3.5 w-3.5 text-faint" />
                  </Link>
                )}

                {onInspectInAnalyzer && (
                  <button
                    type="button"
                    onClick={() => onInspectInAnalyzer(selected)}
                    className="w-full cursor-pointer rounded-md border border-cyan/40 bg-cyan/10 px-3 py-2 text-xs font-medium text-cyan transition hover:bg-cyan/15"
                  >
                    {inspectLabel}
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="flex h-full min-h-[240px] flex-col items-center justify-center p-6 text-center">
              <p className="text-xs font-medium text-ink">Select a record</p>
              <p className="mt-1 text-[11px] text-muted">
                Choose any row in the table to view indicators, timestamps, and incident links.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
