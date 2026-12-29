import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, ClipboardCheck, HelpCircle, XCircle } from "lucide-react";
import { esmApi } from "../../services/esmApi";
import { EndpointStatusBadge, EsmModeBar, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge } from "../../components/ui/Badge";
import { ProgressBar } from "../../components/ui/Feedback";

function ControlCell({ value }: { value: boolean | null }) {
  if (value === true) return <span className="inline-flex items-center gap-1 text-ok"><CheckCircle2 className="h-3.5 w-3.5" /> Pass</span>;
  if (value === false) return <span className="inline-flex items-center gap-1 text-crit"><XCircle className="h-3.5 w-3.5" /> Fail</span>;
  return <span className="inline-flex items-center gap-1 text-faint"><HelpCircle className="h-3.5 w-3.5" /> N/A</span>;
}

export function ComplianceCenterPage() {
  const { mode } = useEsm();
  const query = useQuery({
    queryKey: ["esm-compliance", mode],
    queryFn: () => esmApi.compliance(mode),
  });

  const data = query.data;
  const s = data?.summary;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management"
        title="Compliance Center"
        subtitle="Verify firewall, antivirus, OS update, disk encryption, and screen lock compliance across authorized endpoint agents."
      />

      <EsmModeBar />

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="glass-card rounded-xl p-4">
          <p className="text-[11px] uppercase text-muted">Fleet Compliance</p>
          <p className="tnum mt-1 text-2xl font-semibold text-cyan">{s?.compliance_percentage ?? 0}%</p>
          <ProgressBar value={s?.compliance_percentage ?? 0} tone="cyan" className="mt-2" label="Compliance percentage" />
        </div>
        <div className="glass-card rounded-xl p-4">
          <p className="text-[11px] uppercase text-muted">Compliant Hosts</p>
          <p className="tnum mt-1 text-2xl font-semibold text-ok">{s?.compliant ?? 0}</p>
        </div>
        <div className="glass-card rounded-xl p-4">
          <p className="text-[11px] uppercase text-muted">Non-Compliant</p>
          <p className="tnum mt-1 text-2xl font-semibold text-crit">{s?.non_compliant ?? 0}</p>
        </div>
        <div className="glass-card rounded-xl p-4">
          <p className="text-[11px] uppercase text-muted">Total Evaluated</p>
          <p className="tnum mt-1 text-2xl font-semibold text-ink">{s?.total ?? 0}</p>
        </div>
      </div>

      <SectionCard title="Security Control Baseline" icon={<ClipboardCheck className="h-4 w-4" />}>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-5">
          {(data?.controls ?? []).map((ctrl) => (
            <div key={ctrl.key} className="rounded-xl border border-line bg-canvas/50 p-3.5 text-xs">
              <p className="font-semibold text-ink">{ctrl.label}</p>
              <p className="tnum mt-2 text-2xl font-bold text-cyan">{ctrl.percentage}%</p>
              <ProgressBar value={ctrl.percentage} tone={ctrl.percentage >= 80 ? "ok" : ctrl.percentage >= 50 ? "warn" : "crit"} className="mt-2" label={ctrl.label} />
              <div className="mt-2 flex justify-between text-[10px] text-faint">
                <span className="text-ok">{ctrl.passed} pass</span>
                <span className="text-crit">{ctrl.failed} fail</span>
                <span>{ctrl.unknown} n/a</span>
              </div>
            </div>
          ))}
        </div>
      </SectionCard>

      <SectionCard title="Endpoint Policy Matrix" bodyClassName="p-0">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px] text-left text-xs">
            <thead className="border-b border-line bg-raised/40 text-[10px] tracking-wider text-faint uppercase">
              <tr>
                <th className="px-4 py-3">Endpoint</th>
                <th className="px-4 py-3">Firewall</th>
                <th className="px-4 py-3">Antivirus</th>
                <th className="px-4 py-3">OS Updates</th>
                <th className="px-4 py-3">Encryption</th>
                <th className="px-4 py-3">Screen Lock</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Violations / Fixes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {(data?.endpoints?.length ?? 0) === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-muted">No endpoints available in {mode} mode.</td>
                </tr>
              ) : (
                data!.endpoints.map((ep) => (
                  <tr key={ep.device_id} className="hover:bg-ink/5">
                    <td className="px-4 py-3">
                      <div className="font-semibold text-ink">{ep.device_name}</div>
                      <div className="font-mono text-[10px] text-faint">{ep.device_id} · {ep.os}</div>
                    </td>
                    <td className="px-4 py-3"><ControlCell value={ep.compliance.firewall_enabled} /></td>
                    <td className="px-4 py-3"><ControlCell value={ep.compliance.antivirus_enabled} /></td>
                    <td className="px-4 py-3"><ControlCell value={ep.compliance.os_up_to_date} /></td>
                    <td className="px-4 py-3"><ControlCell value={ep.compliance.disk_encryption_enabled} /></td>
                    <td className="px-4 py-3"><ControlCell value={ep.compliance.screen_lock_enabled} /></td>
                    <td className="px-4 py-3">
                      <div className="flex flex-col gap-1">
                        <Badge tone={ep.compliance.compliant ? "ok" : "crit"}>{ep.compliance.compliant ? "Compliant" : "Non-Compliant"}</Badge>
                        <EndpointStatusBadge status={ep.status} />
                      </div>
                    </td>
                    <td className="px-4 py-3 max-w-[260px]">
                      {ep.recommended_fixes.length === 0 ? (
                        <span className="text-ok">All reported controls satisfied</span>
                      ) : (
                        <ul className="space-y-0.5 text-[11px] text-warn">
                          {ep.recommended_fixes.map((fix, i) => <li key={i}>• {fix}</li>)}
                        </ul>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </SectionCard>
    </div>
  );
}
