import { apiRequest } from "./http";
import { withStreamToken } from "./authApi";

export type EsmDataMode = "LIVE" | "DEMO" | "OFFLINE";
export type EndpointStatus = "Protected" | "Monitoring" | "Warning" | "Critical" | "Offline";
export type RiskCategory = "Low" | "Moderate" | "High" | "Critical";
export type EsmSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type EndpointOs = "Windows" | "Linux" | "macOS";

export interface InstalledApp {
  name: string;
  version: string;
  vendor: string;
  outdated?: boolean;
  latest_version?: string;
}

export interface EndpointCompliance {
  firewall_enabled: boolean | null;
  antivirus_enabled: boolean | null;
  os_up_to_date: boolean | null;
  disk_encryption_enabled: boolean | null;
  screen_lock_enabled: boolean | null;
  missing_updates_count: number | null;
  policy_violations: string[];
  compliant: boolean;
  compliance_score: number;
  last_checked_at: string;
}

export interface RiskFactorBreakdown {
  factor: string;
  weight: number;
  points: number;
  available: boolean;
  detail: string;
}

export interface RiskAssessment {
  endpoint_id: string;
  score: number;
  category: RiskCategory;
  reasons: string[];
  unavailable_evidence: string[];
  recommendations: string[];
  breakdown: RiskFactorBreakdown[];
  assessed_at: string;
}

export interface EndpointRecord {
  device_id: string;
  device_name: string;
  os: EndpointOs;
  os_version: string;
  ip_address: string;
  owner: string;
  department: string;
  data_mode: "LIVE" | "DEMO";
  status: EndpointStatus;
  agent_connected: boolean;
  agent_version: string | null;
  last_active_at: string;
  last_snapshot_at: string;
  registered_at: string;
  isolated: boolean;
  inventory_authorized: boolean;
  installed_apps: InstalledApp[];
  compliance: EndpointCompliance;
  risk_score: number;
  risk_category: RiskCategory;
  risk_reasons: string[];
  risk_history: { timestamp: string; score: number; category: RiskCategory }[];
  connected_domains: string[];
  connected_ips: string[];
}

export interface EsmSecurityEvent {
  event_id: string;
  endpoint_id: string;
  data_mode: "LIVE" | "DEMO";
  category: string;
  timestamp: string;
  severity: EsmSeverity;
  title: string;
  explanation: string;
  recommended_action: string;
  indicator?: string | null;
  source: string;
  acknowledged: boolean;
}

export interface EsmVulnerability {
  id: string;
  cve_id: string;
  data_mode: "LIVE" | "DEMO";
  application: string;
  installed_version: string;
  fixed_version: string | null;
  cvss_score: number | null;
  cvss_severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNKNOWN";
  affected_endpoints: string[];
  summary: string;
  recommended_update: string;
  patch_status: "OPEN" | "PENDING_APPROVAL" | "PATCHED" | "ACCEPTED_RISK";
  authorized_by: string | null;
  authorized_at: string | null;
  source: string;
  detected_at: string;
}

export interface EsmIncidentAction {
  id: string;
  action: string;
  actor: string;
  note: string;
  executed: boolean;
  timestamp: string;
}

export interface EsmIncident {
  incident_id: string;
  data_mode: "LIVE" | "DEMO";
  title: string;
  severity: EsmSeverity;
  status: "OPEN" | "INVESTIGATING" | "CONTAINED" | "RESOLVED";
  affected_endpoints: string[];
  correlated_event_ids: string[];
  correlated_channels: string[];
  summary: string;
  recommended_containment: string[];
  actions: EsmIncidentAction[];
  created_at: string;
  updated_at: string;
  confidence: number;
}

export interface EsmCorrelationRecord {
  correlation_id: string;
  data_mode: "LIVE" | "DEMO";
  title: string;
  indicator_type: string;
  indicator_value: string;
  channels: { channel: string; source_id: string; summary: string; timestamp: string }[];
  affected_endpoints: string[];
  confidence: number;
  risk_level: RiskCategory;
  ai_assessment: string;
  caveat: string;
  linked_incident_id: string | null;
  created_at: string;
}

export interface EsmTimelineEntry {
  id: string;
  data_mode: "LIVE" | "DEMO";
  endpoint_id: string | null;
  event_type: string;
  severity: EsmSeverity;
  title: string;
  description: string;
  actor: string;
  timestamp: string;
}

export interface EsmOverviewResponse {
  mode: EsmDataMode;
  is_demo: boolean;
  last_snapshot_at: string | null;
  metrics: {
    total_endpoints: number;
    active_endpoints: number;
    devices_requiring_attention: number;
    critical_incidents: number;
    vulnerable_endpoints: number;
    compliance_percentage: number;
    realtime_event_count: number;
  };
  status_distribution: { name: EndpointStatus; value: number }[];
  os_distribution: { name: string; value: number }[];
  risk_distribution: { name: RiskCategory; value: number }[];
  recent_incidents: EsmIncident[];
  recent_events: EsmSecurityEvent[];
  agent_connection: {
    live_registered: number;
    live_connected: number;
    gemini_configured: boolean;
    nvd_api_key_configured: boolean;
  };
}

export const esmApi = {
  overview: (mode: EsmDataMode) => apiRequest<EsmOverviewResponse>(`/esm/overview?mode=${mode}`),

  endpoints: (mode: EsmDataMode, params: { search?: string; os?: string; status?: string; sort?: string } = {}) => {
    const q = new URLSearchParams({ mode });
    if (params.search) q.set("search", params.search);
    if (params.os && params.os !== "ALL") q.set("os", params.os);
    if (params.status && params.status !== "ALL") q.set("status", params.status);
    if (params.sort) q.set("sort", params.sort);
    return apiRequest<{ mode: EsmDataMode; endpoints: EndpointRecord[]; count: number }>(`/esm/endpoints?${q}`);
  },

  endpointDetail: (deviceId: string) =>
    apiRequest<{
      endpoint: EndpointRecord;
      risk_assessment: RiskAssessment;
      vulnerabilities: EsmVulnerability[];
      events: EsmSecurityEvent[];
      history: EsmTimelineEntry[];
    }>(`/esm/endpoints/${encodeURIComponent(deviceId)}`),

  registerEndpoint: (payload: {
    device_name: string;
    os: EndpointOs;
    os_version?: string;
    ip_address?: string;
    owner: string;
    department?: string;
    data_mode: "LIVE" | "DEMO";
    inventory_authorized: boolean;
    firewall_enabled?: boolean | null;
    antivirus_enabled?: boolean | null;
    os_up_to_date?: boolean | null;
    disk_encryption_enabled?: boolean | null;
    screen_lock_enabled?: boolean | null;
    missing_updates_count?: number | null;
  }) =>
    apiRequest<{
      endpoint: EndpointRecord;
      enrollment_token: string;
      enrollment_expires_hours: number;
      note: string;
    }>("/esm/endpoints", { method: "POST", body: payload }),

  deleteEndpoint: (deviceId: string) =>
    apiRequest<{ removed?: boolean; device_id?: string }>(
      `/esm/endpoints/${encodeURIComponent(deviceId)}`,
      { method: "DELETE" },
    ),

  events: (mode: EsmDataMode, params: { severity?: string; category?: string; endpoint_id?: string } = {}) => {
    const q = new URLSearchParams({ mode });
    if (params.severity && params.severity !== "ALL") q.set("severity", params.severity);
    if (params.category && params.category !== "ALL") q.set("category", params.category);
    if (params.endpoint_id && params.endpoint_id !== "ALL") q.set("endpoint_id", params.endpoint_id);
    return apiRequest<{ mode: EsmDataMode; events: EsmSecurityEvent[]; count: number }>(`/esm/events?${q}`);
  },

  acknowledgeEvent: (eventId: string) =>
    apiRequest<EsmSecurityEvent>(`/esm/events/${encodeURIComponent(eventId)}/acknowledge`, { method: "PATCH" }),

  simulateDemoEvent: (payload: { endpoint_id?: string; category: string; severity: EsmSeverity; title?: string }) =>
    apiRequest<EsmSecurityEvent>("/esm/demo/simulate-event", { method: "POST", body: payload }),

  risk: (mode: EsmDataMode) =>
    apiRequest<{
      mode: EsmDataMode;
      scoring_model: {
        scale: string;
        tiers: { label: string; range: string }[];
        weights: { factor: string; max_points: number }[];
      };
      assessments: {
        endpoint: {
          device_id: string;
          device_name: string;
          os: EndpointOs;
          owner: string;
          status: EndpointStatus;
          data_mode: "LIVE" | "DEMO";
          risk_history: { timestamp: string; score: number; category: RiskCategory }[];
        };
        assessment: RiskAssessment;
      }[];
    }>(`/esm/risk?mode=${mode}`),

  vulnerabilities: (mode: EsmDataMode) =>
    apiRequest<{
      mode: EsmDataMode;
      summary: { total: number; open: number; pending_approval: number; patched: number; remediation_progress: number };
      vulnerabilities: EsmVulnerability[];
    }>(`/esm/vulnerabilities?mode=${mode}`),

  nvdSearch: (query: string) =>
    apiRequest<{
      query: string;
      count: number;
      source: string;
      results: {
        cve_id: string;
        cvss_score: number | null;
        cvss_severity: string;
        summary: string;
        published: string | null;
        source: string;
      }[];
    }>(`/esm/vulnerabilities/nvd-search?query=${encodeURIComponent(query)}`, { timeoutMs: 10000 }),

  updatePatchStatus: (vulnId: string, patchStatus: EsmVulnerability["patch_status"], adminAuthorized: boolean) =>
    apiRequest<EsmVulnerability>(`/esm/vulnerabilities/${encodeURIComponent(vulnId)}/patch`, {
      method: "PATCH",
      body: { patch_status: patchStatus, admin_authorized: adminAuthorized },
    }),

  compliance: (mode: EsmDataMode) =>
    apiRequest<{
      mode: EsmDataMode;
      summary: { total: number; compliant: number; non_compliant: number; compliance_percentage: number };
      controls: { key: string; label: string; passed: number; failed: number; unknown: number; percentage: number }[];
      endpoints: {
        device_id: string;
        device_name: string;
        os: EndpointOs;
        owner: string;
        status: EndpointStatus;
        compliance: EndpointCompliance;
        recommended_fixes: string[];
      }[];
    }>(`/esm/compliance?mode=${mode}`),

  incidents: (mode: EsmDataMode) =>
    apiRequest<{ mode: EsmDataMode; incidents: EsmIncident[]; count: number }>(`/esm/incidents?mode=${mode}`),

  createIncident: (payload: {
    data_mode: "LIVE" | "DEMO";
    title: string;
    severity: EsmSeverity;
    affected_endpoints: string[];
    summary: string;
    correlated_channels?: string[];
  }) => apiRequest<EsmIncident>("/esm/incidents", { method: "POST", body: payload }),

  incidentAction: (incidentId: string, payload: { action: string; note?: string; confirmed?: boolean }) =>
    apiRequest<{ incident: EsmIncident; action: EsmIncidentAction }>(
      `/esm/incidents/${encodeURIComponent(incidentId)}/action`,
      { method: "POST", body: payload },
    ),

  correlations: (mode: EsmDataMode) =>
    apiRequest<{
      mode: EsmDataMode;
      correlations: EsmCorrelationRecord[];
      count: number;
      channels_connected: string[];
      caveat: string;
    }>(`/esm/correlation?mode=${mode}`),

  evaluateCorrelations: (mode: "LIVE" | "DEMO") =>
    apiRequest<{ mode: string; newly_correlated: number; created: EsmCorrelationRecord[] }>(
      "/esm/correlation/evaluate",
      { method: "POST", body: { mode } },
    ),

  timeline: (mode: EsmDataMode, params: { device_id?: string; event_type?: string; severity?: string; from?: string; to?: string } = {}) => {
    const q = new URLSearchParams({ mode });
    if (params.device_id && params.device_id !== "ALL") q.set("device_id", params.device_id);
    if (params.event_type && params.event_type !== "ALL") q.set("event_type", params.event_type);
    if (params.severity && params.severity !== "ALL") q.set("severity", params.severity);
    if (params.from) q.set("from", params.from);
    if (params.to) q.set("to", params.to);
    return apiRequest<{ mode: EsmDataMode; entries: EsmTimelineEntry[]; count: number }>(`/esm/timeline?${q}`);
  },

  exportTimelineUrl: (mode: EsmDataMode) =>
    withStreamToken(`${import.meta.env.VITE_API_BASE_URL ?? "/api/v1"}/esm/timeline/export?mode=${mode}`),

  askAssistant: (question: string, mode: EsmDataMode, explanationLevel: "simple" | "technical" = "simple") =>
    apiRequest<{
      mode: EsmDataMode;
      model: string;
      answer: string;
      explanation_level?: "simple" | "technical";
      evidence_counts: {
        endpoints: number;
        vulnerabilities: number;
        incidents: number;
        events: number;
        correlations: number;
      };
      generated_at: string;
    }>("/esm/assistant", {
      method: "POST",
      body: { question, mode, explanation_level: explanationLevel },
      timeoutMs: 25000,
    }),
};
