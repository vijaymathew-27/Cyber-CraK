import { useEffect, useState } from "react";
import { CheckCircle2, Plug, RefreshCw, XCircle } from "lucide-react";
import { buildAuthHeaders } from "../../services/authApi";
import { useDataMode } from "../../context/DataModeContext";
import { Button } from "../../components/ui/Button";
import { InfoTip } from "../../components/ui/InfoTip";

interface ProviderStatus {
  id: string;
  name: string;
  category: string;
  status: "CONNECTED" | "NOT_CONNECTED";
  mode: string;
  required_env: string[];
  description: string;
}

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? import.meta.env.VITE_API_URL ?? "/api/v1";

export function IntegrationsPage() {
  const { mode } = useDataMode();
  const [providers, setProviders] = useState<ProviderStatus[]>([]);
  const [connectedCount, setConnectedCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [lastChecked, setLastChecked] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const r = await fetch(`${API_BASE}/integrations/status`, {
        credentials: "include",
        headers: buildAuthHeaders(),
      });
      if (r.ok) {
        const d = await r.json();
        setProviders(d.providers || []);
        setConnectedCount(d.connected_count || 0);
        setLastChecked(new Date().toLocaleTimeString());
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight text-ink">
            <Plug className="h-5 w-5 text-cyan" />
            Integrations &amp; Data Sources
            <InfoTip text="Shows the real configuration status of external APIs used in Live Mode. Demo Mode works immediately without requiring any API keys." />
          </h1>
          <p className="mt-1 text-xs text-muted">
            Connection status for external threat intelligence, geolocation, email, SMS, and AI services.
          </p>
        </div>

        <div className="flex items-center gap-3 text-xs">
          <span className="text-muted">
            {connectedCount} / {providers.length} connected
            {lastChecked ? ` · checked ${lastChecked}` : ""}
          </span>
          <Button variant="ghost" size="sm" onClick={load} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Recheck
          </Button>
        </div>
      </div>

      {mode === "DEMO" && (
        <div className="rounded-lg border border-warn/25 bg-warn/[0.06] px-4 py-2.5 text-xs text-warn">
          Demo Mode runs immediately with synthetic records and does not require any integrations below. Configure server environment variables when you are ready to use Live Mode.
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
        {providers.map((p) => (
          <div key={p.id} className="flex flex-col justify-between rounded-lg border border-line bg-panel p-4">
            <div>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="text-[10.5px] font-medium uppercase tracking-wider text-faint">
                    {p.category}
                  </p>
                  <h2 className="mt-0.5 text-sm font-semibold text-ink">{p.name}</h2>
                </div>
                {p.status === "CONNECTED" ? (
                  <span className="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-ok">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Connected
                  </span>
                ) : (
                  <span className="inline-flex shrink-0 items-center gap-1 text-[11px] text-faint">
                    <XCircle className="h-3.5 w-3.5" /> Integration not configured
                  </span>
                )}
              </div>
              <p className="mt-2 text-xs leading-relaxed text-muted">{p.description}</p>
            </div>

            <div className="mt-3.5 border-t border-line pt-2.5 text-[11px] text-faint">
              <div className="flex items-center justify-between gap-2">
                <span>Type</span>
                <span className="text-muted">{p.mode}</span>
              </div>
              <div className="mt-1">
                Server env: <span className="font-mono text-[10.5px] text-cyan">{p.required_env.join(", ")}</span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
