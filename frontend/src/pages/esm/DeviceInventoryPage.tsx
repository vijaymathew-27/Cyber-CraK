import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Laptop, Plus, Search, Trash2, X } from "lucide-react";
import { esmApi, type EndpointOs, type EndpointRecord } from "../../services/esmApi";
import { EndpointStatusBadge, EsmModeBar, RiskScoreBadge, formatRelative, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { useToast } from "../../components/ui/Toast";

export function DeviceInventoryPage() {
  const { mode } = useEsm();
  const qc = useQueryClient();
  const toast = useToast();

  const [search, setSearch] = useState("");
  const [osFilter, setOsFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState("risk_desc");

  const [showAdd, setShowAdd] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [issuedToken, setIssuedToken] = useState<{ token: string; deviceId: string } | null>(null);

  // Registration form
  const [deviceName, setDeviceName] = useState("");
  const [os, setOs] = useState<EndpointOs>("Windows");
  const [ipAddress, setIpAddress] = useState("");
  const [owner, setOwner] = useState("");
  const [department, setDepartment] = useState("");
  const [inventoryAuthorized, setInventoryAuthorized] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const listQuery = useQuery({
    queryKey: ["esm-endpoints", mode, search, osFilter, statusFilter, sortBy],
    queryFn: () => esmApi.endpoints(mode, { search, os: osFilter, status: statusFilter, sort: sortBy }),
  });

  const detailQuery = useQuery({
    queryKey: ["esm-endpoint-detail", selectedId],
    queryFn: () => esmApi.endpointDetail(selectedId!),
    enabled: Boolean(selectedId),
  });

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!deviceName.trim() || !owner.trim()) return;
    setSubmitting(true);
    try {
      const res = await esmApi.registerEndpoint({
        device_name: deviceName.trim(),
        os,
        ip_address: ipAddress.trim() || undefined,
        owner: owner.trim(),
        department: department.trim() || "General",
        data_mode: mode === "DEMO" ? "DEMO" : "LIVE",
        inventory_authorized: inventoryAuthorized,
      });
      setIssuedToken({ token: res.enrollment_token, deviceId: res.endpoint.device_id });
      setDeviceName("");
      setIpAddress("");
      setOwner("");
      setDepartment("");
      setShowAdd(false);
      qc.invalidateQueries({ queryKey: ["esm-endpoints"] });
      qc.invalidateQueries({ queryKey: ["esm-overview"] });
      toast.success("Endpoint registered", `${res.endpoint.device_name} added (${res.endpoint.data_mode})`);
    } catch (err) {
      toast.error("Registration failed", err instanceof Error ? err.message : "Error");
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (ep: EndpointRecord) => {
    try {
      await esmApi.deleteEndpoint(ep.device_id);
      if (selectedId === ep.device_id) setSelectedId(null);
      qc.invalidateQueries({ queryKey: ["esm-endpoints"] });
      qc.invalidateQueries({ queryKey: ["esm-overview"] });
      toast.info("Endpoint removed", `${ep.device_name} revoked from inventory`);
    } catch (err) {
      toast.error("Removal failed", err instanceof Error ? err.message : "Error");
    }
  };

  const endpoints = listQuery.data?.endpoints ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management"
        title="Smart Endpoint Inventory"
        subtitle="Register, inspect, search, filter, and manage authorized Windows, Linux, and macOS endpoints."
        actions={
          <Button variant="primary" size="sm" onClick={() => setShowAdd(true)}>
            <Plus className="h-3.5 w-3.5" />
            Register Endpoint
          </Button>
        }
      />

      <EsmModeBar />

      {issuedToken && (
        <div className="rounded-xl border border-ok/40 bg-ok/10 p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="font-semibold text-ok">One-Time Enrollment Token Issued ({issuedToken.deviceId})</p>
              <p className="mt-1 text-muted">Copy this token now to enroll the endpoint agent via <code className="text-cyan">POST /api/v1/esm/agent/enroll</code>. It is hashed on the server and will not be displayed again.</p>
            </div>
            <button onClick={() => setIssuedToken(null)} className="cursor-pointer text-muted hover:text-ink" aria-label="Dismiss token">
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="mt-2.5 flex items-center gap-2 rounded-lg border border-line bg-canvas p-2.5 font-mono text-cyan">
            <span className="truncate flex-1">{issuedToken.token}</span>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                navigator.clipboard.writeText(issuedToken.token);
                toast.success("Copied", "Enrollment token copied to clipboard");
              }}
            >
              <Copy className="h-3 w-3" />
              Copy
            </Button>
          </div>
        </div>
      )}

      {/* Search & Filters */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-line bg-panel/70 p-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-faint" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by device ID, name, IP, owner, or department..."
            className="w-full rounded-lg border border-line bg-canvas py-1.5 pr-3 pl-8 text-xs text-ink outline-none focus:border-cyan"
          />
        </div>
        <select value={osFilter} onChange={(e) => setOsFilter(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink">
          <option value="ALL">All OS</option>
          <option value="Windows">Windows</option>
          <option value="Linux">Linux</option>
          <option value="macOS">macOS</option>
        </select>
        <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink">
          <option value="ALL">All Statuses</option>
          <option value="Protected">Protected</option>
          <option value="Monitoring">Monitoring</option>
          <option value="Warning">Warning</option>
          <option value="Critical">Critical</option>
          <option value="Offline">Offline</option>
        </select>
        <select value={sortBy} onChange={(e) => setSortBy(e.target.value)} className="rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink">
          <option value="risk_desc">Sort: Highest Risk</option>
          <option value="risk_asc">Sort: Lowest Risk</option>
          <option value="name">Sort: Name</option>
          <option value="recent">Sort: Last Active</option>
        </select>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className={selectedId ? "xl:col-span-2" : "xl:col-span-3"}>
          <SectionCard title={`Registered Endpoints (${endpoints.length})`} icon={<Laptop className="h-4 w-4" />} bodyClassName="p-0">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[780px] text-left text-xs">
                <thead className="border-b border-line bg-raised/40 text-[10px] tracking-wider text-faint uppercase">
                  <tr>
                    <th className="px-4 py-3">Device</th>
                    <th className="px-4 py-3">OS</th>
                    <th className="px-4 py-3">IP Address</th>
                    <th className="px-4 py-3">Owner</th>
                    <th className="px-4 py-3">Last Active</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Risk Score</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {endpoints.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-4 py-12 text-center text-muted">
                        No endpoints match this mode and filter. Click <strong>Register Endpoint</strong> to add one.
                      </td>
                    </tr>
                  ) : (
                    endpoints.map((ep) => (
                      <tr
                        key={ep.device_id}
                        onClick={() => setSelectedId(ep.device_id)}
                        className={`cursor-pointer transition hover:bg-ink/5 ${selectedId === ep.device_id ? "bg-brand/10" : ""}`}
                      >
                        <td className="px-4 py-3">
                          <div className="font-semibold text-ink">{ep.device_name}</div>
                          <div className="font-mono text-[10px] text-faint">{ep.device_id} · {ep.data_mode}</div>
                        </td>
                        <td className="px-4 py-3">
                          <div className="text-ink">{ep.os}</div>
                          <div className="text-[10px] text-faint">{ep.os_version}</div>
                        </td>
                        <td className="px-4 py-3 font-mono text-ink">{ep.ip_address}</td>
                        <td className="px-4 py-3">
                          <div className="text-ink">{ep.owner}</div>
                          <div className="text-[10px] text-faint">{ep.department}</div>
                        </td>
                        <td className="px-4 py-3 text-muted">{formatRelative(ep.last_active_at)}</td>
                        <td className="px-4 py-3">
                          <EndpointStatusBadge status={ep.status} />
                          {ep.isolated && <Badge tone="crit" className="ml-1">Isolated</Badge>}
                        </td>
                        <td className="px-4 py-3">
                          <RiskScoreBadge score={ep.risk_score} category={ep.risk_category} />
                        </td>
                        <td className="px-4 py-3 text-right">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDelete(ep);
                            }}
                            className="cursor-pointer rounded-md p-1.5 text-muted hover:bg-crit/15 hover:text-crit"
                            aria-label={`Remove ${ep.device_name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </SectionCard>
        </div>

        {/* Device Detail Drawer */}
        {selectedId && (
          <SectionCard
            title={detailQuery.data?.endpoint.device_name ?? "Loading..."}
            subtitle={detailQuery.data?.endpoint.device_id}
            action={
              <button onClick={() => setSelectedId(null)} className="cursor-pointer text-muted hover:text-ink" aria-label="Close detail">
                <X className="h-4 w-4" />
              </button>
            }
          >
            {detailQuery.data ? (
              <div className="space-y-4 text-xs">
                <div className="flex flex-wrap gap-2">
                  <EndpointStatusBadge status={detailQuery.data.endpoint.status} />
                  <RiskScoreBadge score={detailQuery.data.risk_assessment.score} category={detailQuery.data.risk_assessment.category} />
                  <Badge tone={detailQuery.data.endpoint.agent_connected ? "ok" : "muted"}>
                    {detailQuery.data.endpoint.agent_connected ? "Agent Connected" : "Agent Offline"}
                  </Badge>
                </div>

                <div>
                  <p className="mb-1.5 font-semibold text-ink">Risk Factors</p>
                  <ul className="space-y-1 text-muted">
                    {detailQuery.data.risk_assessment.reasons.map((r, i) => (
                      <li key={i}>• {r}</li>
                    ))}
                  </ul>
                  {detailQuery.data.risk_assessment.unavailable_evidence.length > 0 && (
                    <div className="mt-2 rounded-lg border border-warn/30 bg-warn/10 p-2 text-[11px] text-warn">
                      <strong>Unavailable evidence:</strong> {detailQuery.data.risk_assessment.unavailable_evidence.join("; ")}
                    </div>
                  )}
                </div>

                <div>
                  <p className="mb-1.5 font-semibold text-ink">
                    Authorized Application Inventory ({detailQuery.data.endpoint.installed_apps.length})
                  </p>
                  {!detailQuery.data.endpoint.inventory_authorized ? (
                    <p className="text-muted">Software inventory collection has not been authorized for this endpoint.</p>
                  ) : detailQuery.data.endpoint.installed_apps.length === 0 ? (
                    <p className="text-muted">Waiting for agent software inventory report.</p>
                  ) : (
                    <div className="space-y-1.5">
                      {detailQuery.data.endpoint.installed_apps.map((app, i) => (
                        <div key={i} className="flex items-center justify-between rounded-md border border-line/70 bg-canvas/50 px-2.5 py-1.5">
                          <div>
                            <p className="font-medium text-ink">{app.name}</p>
                            <p className="text-[10px] text-faint">{app.vendor}</p>
                          </div>
                          <div className="text-right">
                            <span className="font-mono text-ink">{app.version}</span>
                            {app.outdated && <div className="text-[10px] text-warn">Latest: {app.latest_version}</div>}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div>
                  <p className="mb-1.5 font-semibold text-ink">Device Security History</p>
                  <div className="max-h-44 space-y-1.5 overflow-y-auto">
                    {detailQuery.data.history.slice(0, 8).map((h) => (
                      <div key={h.id} className="rounded border border-line/60 bg-canvas/40 px-2.5 py-1.5">
                        <p className="font-medium text-ink">{h.title}</p>
                        <p className="text-[10px] text-faint">{new Date(h.timestamp).toLocaleString()}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              <p className="py-8 text-center text-xs text-muted">Loading endpoint details...</p>
            )}
          </SectionCard>
        )}
      </div>

      {/* Add Endpoint Modal */}
      {showAdd && (
        <div className="fixed inset-0 z-[80] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleRegister} className="w-full max-w-md space-y-4 rounded-2xl border border-line bg-elevated p-6 shadow-pop">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-ink">Register Endpoint ({mode === "DEMO" ? "DEMO" : "LIVE"})</h2>
              <button type="button" onClick={() => setShowAdd(false)} className="cursor-pointer text-muted hover:text-ink">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-muted">Device Name *</label>
                <input required value={deviceName} onChange={(e) => setDeviceName(e.target.value)} placeholder="e.g. ENG-LNX-024" className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-muted">Operating System</label>
                  <select value={os} onChange={(e) => setOs(e.target.value as EndpointOs)} className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink">
                    <option value="Windows">Windows</option>
                    <option value="Linux">Linux</option>
                    <option value="macOS">macOS (Planned)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-muted">IP Address</label>
                  <input value={ipAddress} onChange={(e) => setIpAddress(e.target.value)} placeholder="Optional / agent report" className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink" />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-muted">Device Owner *</label>
                  <input required value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="e.g. A. Raman" className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink" />
                </div>
                <div>
                  <label className="block text-muted">Department</label>
                  <input value={department} onChange={(e) => setDepartment(e.target.value)} placeholder="e.g. Engineering" className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink" />
                </div>
              </div>
              <label className="flex items-start gap-2 text-muted">
                <input type="checkbox" checked={inventoryAuthorized} onChange={(e) => setInventoryAuthorized(e.target.checked)} className="mt-0.5" />
                <span>Authorize installed application inventory collection for vulnerability mapping.</span>
              </label>
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" size="sm" onClick={() => setShowAdd(false)}>Cancel</Button>
              <Button type="submit" variant="primary" size="sm" loading={submitting}>Register & Issue Token</Button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
