import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, ShieldAlert, Siren, Unlock, X } from "lucide-react";
import { esmApi, type EsmIncident, type EsmSeverity } from "../../services/esmApi";
import { EsmModeBar, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge, RiskBadge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { useToast } from "../../components/ui/Toast";

export function IncidentResponsePage() {
  const { mode } = useEsm();
  const qc = useQueryClient();
  const toast = useToast();

  const [showCreate, setShowCreate] = useState(false);
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState<EsmSeverity>("HIGH");
  const [endpointsText, setEndpointsText] = useState("");
  const [summary, setSummary] = useState("");

  const [noteById, setNoteById] = useState<Record<string, string>>({});
  const [confirmIsolation, setConfirmIsolation] = useState<{ inc: EsmIncident; action: "CONTAIN_ISOLATE" | "RELEASE_ISOLATION" } | null>(null);

  const query = useQuery({
    queryKey: ["esm-incidents", mode],
    queryFn: () => esmApi.incidents(mode),
  });

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    try {
      await esmApi.createIncident({
        data_mode: mode === "DEMO" ? "DEMO" : "LIVE",
        title: title.trim(),
        severity,
        affected_endpoints: endpointsText.split(",").map((s) => s.trim()).filter(Boolean),
        summary: summary.trim() || "Manually created endpoint incident for investigation.",
      });
      setTitle("");
      setEndpointsText("");
      setSummary("");
      setShowCreate(false);
      qc.invalidateQueries({ queryKey: ["esm-incidents"] });
      qc.invalidateQueries({ queryKey: ["esm-overview"] });
      toast.success("Incident created", "Logged to forensic timeline and audit trail");
    } catch (err) {
      toast.error("Failed", err instanceof Error ? err.message : "Error");
    }
  };

  const runAction = async (incidentId: string, action: string, confirmed = false) => {
    try {
      const note = noteById[incidentId] ?? "";
      const res = await esmApi.incidentAction(incidentId, { action, note, confirmed });
      setNoteById((prev) => ({ ...prev, [incidentId]: "" }));
      setConfirmIsolation(null);
      qc.invalidateQueries({ queryKey: ["esm-incidents"] });
      qc.invalidateQueries({ queryKey: ["esm-endpoints"] });
      qc.invalidateQueries({ queryKey: ["esm-overview"] });
      const label = action.replace(/_/g, " ");
      if (res.action.executed) {
        toast.success(label, res.action.note);
      } else {
        toast.warning(label, "Action queued — endpoint agent currently offline.");
      }
    } catch (err) {
      toast.error("Action failed", err instanceof Error ? err.message : "Error");
    }
  };

  const incidents = query.data?.incidents ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management"
        title="Endpoint Incident Response"
        subtitle="Manage correlated incidents, record analyst actions, review containment playbooks, and execute confirmation-gated endpoint isolation."
        actions={
          <Button variant="primary" size="sm" onClick={() => setShowCreate(true)}>
            <Plus className="h-3.5 w-3.5" />
            Create Incident
          </Button>
        }
      />

      <EsmModeBar />

      {incidents.length === 0 ? (
        <div className="rounded-xl border border-line bg-panel p-10 text-center text-xs text-muted">
          <Siren className="mx-auto mb-2 h-8 w-8 text-faint" />
          No incidents open in {mode} mode.
        </div>
      ) : (
        <div className="space-y-4">
          {incidents.map((inc) => (
            <SectionCard
              key={inc.incident_id}
              title={inc.title}
              subtitle={`${inc.incident_id} · Created ${new Date(inc.created_at).toLocaleString()} · Confidence ${Math.round(inc.confidence * 100)}%`}
              icon={<Siren className="h-4 w-4" />}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  <RiskBadge level={inc.severity} />
                  <Badge tone={inc.status === "RESOLVED" ? "ok" : inc.status === "CONTAINED" ? "cyan" : "warn"}>{inc.status}</Badge>
                  <Badge tone={inc.data_mode === "LIVE" ? "ok" : "warn"}>{inc.data_mode}</Badge>
                </div>
              }
            >
              <div className="space-y-4 text-xs">
                <p className="text-muted">{inc.summary}</p>
                <div className="flex flex-wrap gap-2">
                  <span className="text-faint">Affected Endpoints:</span>
                  {inc.affected_endpoints.length ? inc.affected_endpoints.map((ep) => <Badge key={ep} tone="brand">{ep}</Badge>) : <span className="text-muted">None specified</span>}
                  <span className="ml-3 text-faint">Channels:</span>
                  {inc.correlated_channels.map((ch) => <Badge key={ch} tone="cyan">{ch}</Badge>)}
                </div>

                <div className="rounded-lg border border-line bg-canvas/50 p-3">
                  <p className="font-semibold text-ink">Recommended Containment Procedures</p>
                  <ul className="mt-1 space-y-1 text-muted">
                    {inc.recommended_containment.map((step, i) => <li key={i}>• {step}</li>)}
                  </ul>
                </div>

                {/* Actions */}
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    value={noteById[inc.incident_id] ?? ""}
                    onChange={(e) => setNoteById((prev) => ({ ...prev, [inc.incident_id]: e.target.value }))}
                    placeholder="Add analyst note or containment rationale..."
                    className="flex-1 min-w-[220px] rounded-lg border border-line bg-canvas px-3 py-1.5 text-ink outline-none focus:border-cyan"
                  />
                  <Button variant="secondary" size="sm" onClick={() => runAction(inc.incident_id, "ADD_NOTE")}>Add Note</Button>
                  <Button variant="secondary" size="sm" onClick={() => runAction(inc.incident_id, "INVESTIGATE")}>Investigate</Button>
                  {inc.status !== "CONTAINED" ? (
                    <Button variant="danger" size="sm" onClick={() => setConfirmIsolation({ inc, action: "CONTAIN_ISOLATE" })}>
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Isolate Endpoint
                    </Button>
                  ) : (
                    <Button variant="secondary" size="sm" onClick={() => setConfirmIsolation({ inc, action: "RELEASE_ISOLATION" })}>
                      <Unlock className="h-3.5 w-3.5" />
                      Release Isolation
                    </Button>
                  )}
                  <Button variant="primary" size="sm" onClick={() => runAction(inc.incident_id, "RESOLVE")}>Resolve</Button>
                </div>

                {/* Audit Actions History */}
                {inc.actions.length > 0 && (
                  <div className="space-y-1.5 border-t border-line/60 pt-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-faint">Recorded Response Actions</p>
                    {inc.actions.map((act) => (
                      <div key={act.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-line/60 bg-canvas/40 px-2.5 py-1.5">
                        <div>
                          <span className="font-mono text-cyan">{act.action}</span>
                          <span className="mx-1.5 text-faint">by</span>
                          <span className="text-ink">{act.actor}</span>
                          <span className="ml-2 text-muted">— {act.note}</span>
                        </div>
                        <span className="text-[10px] text-faint">{new Date(act.timestamp).toLocaleString()}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </SectionCard>
          ))}
        </div>
      )}

      {/* Confirm Disruptive Isolation Modal */}
      {confirmIsolation && (
        <div className="fixed inset-0 z-[80] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md space-y-4 rounded-2xl border border-crit/40 bg-elevated p-6 shadow-pop text-xs">
            <div className="flex items-center gap-2 text-crit">
              <ShieldAlert className="h-5 w-5" />
              <h3 className="text-base font-semibold text-ink">
                {confirmIsolation.action === "CONTAIN_ISOLATE" ? "Confirm Endpoint Isolation" : "Confirm Release from Isolation"}
              </h3>
            </div>
            <p className="text-muted">
              This is a disruptive network-containment action affecting{" "}
              <strong className="font-mono text-ink">{confirmIsolation.inc.affected_endpoints.join(", ")}</strong>.
              It will be logged permanently in the CyberKill audit trail and forensic timeline. Only connected authenticated agents receive live commands.
            </p>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" size="sm" onClick={() => setConfirmIsolation(null)}>Cancel</Button>
              <Button
                variant={confirmIsolation.action === "CONTAIN_ISOLATE" ? "danger" : "primary"}
                size="sm"
                onClick={() => runAction(confirmIsolation.inc.incident_id, confirmIsolation.action, true)}
              >
                Confirm Action
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Create Incident Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-[80] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <form onSubmit={handleCreate} className="w-full max-w-md space-y-4 rounded-2xl border border-line bg-elevated p-6 shadow-pop text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-ink">Create Endpoint Incident</h3>
              <button type="button" onClick={() => setShowCreate(false)} className="cursor-pointer text-muted hover:text-ink"><X className="h-4 w-4" /></button>
            </div>
            <div className="space-y-3">
              <div>
                <label className="block text-muted">Incident Title *</label>
                <input required value={title} onChange={(e) => setTitle(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink" />
              </div>
              <div>
                <label className="block text-muted">Severity</label>
                <select value={severity} onChange={(e) => setSeverity(e.target.value as EsmSeverity)} className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink">
                  <option value="LOW">LOW</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="HIGH">HIGH</option>
                  <option value="CRITICAL">CRITICAL</option>
                </select>
              </div>
              <div>
                <label className="block text-muted">Affected Endpoint IDs (comma-separated)</label>
                <input value={endpointsText} onChange={(e) => setEndpointsText(e.target.value)} placeholder="e.g. DEMO-EP-001" className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink" />
              </div>
              <div>
                <label className="block text-muted">Summary</label>
                <textarea rows={3} value={summary} onChange={(e) => setSummary(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-canvas px-3 py-2 text-ink" />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" size="sm" onClick={() => setShowCreate(false)}>Cancel</Button>
              <Button type="submit" variant="primary" size="sm">Create Incident</Button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
