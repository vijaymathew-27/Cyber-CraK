import { buildAuthHeaders, withStreamToken } from "./authApi";

export type GlobeMode = "LIVE" | "DEMO";

export type GlobeEventCategory =
  | "ip_intel"
  | "email_phishing"
  | "sms_threat"
  | "caller_reputation"
  | "endpoint_alert"
  | "correlated_incident";

export type GlobeSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface CorrelatedEvidenceItem {
  channel: string;
  source_id: string;
  summary: string;
  confidence: number;
  relation_type: "CONFIRMED" | "POSSIBLE_ASSOCIATION";
}

export interface GlobeThreatEvent {
  event_id: string;
  event_category: GlobeEventCategory;
  category_label: string;
  data_state: "LIVE" | "HISTORICAL" | "DEMO";
  is_demo: boolean;
  indicator: string;
  indicator_type: "IP" | "DOMAIN" | "EMAIL" | "PHONE" | "SMS_SENDER" | "ENDPOINT" | "INCIDENT";
  ip_address: string | null;
  city: string | null;
  region: string | null;
  country: string | null;
  country_code: string | null;
  latitude: number;
  longitude: number;
  dest_latitude: number | null;
  dest_longitude: number | null;
  dest_label: string | null;
  isp: string | null;
  asn: string | null;
  organization: string | null;
  is_vpn_or_proxy: boolean;
  is_hosting: boolean;
  geo_precision: "APPROXIMATE_IP" | "CONSENT_GPS" | "DEMO_SYNTHETIC" | "UNAVAILABLE";
  geo_note: string;
  severity: GlobeSeverity;
  risk_score: number;
  confidence_level: number;
  status: "ACTIVE" | "INVESTIGATING" | "CONTAINED" | "RESOLVED" | "HISTORICAL";
  detection_source: string;
  title: string;
  summary: string;
  related_endpoint_id: string | null;
  related_incident_id: string | null;
  correlation_status: "CONFIRMED" | "POSSIBLE_ASSOCIATION" | "STANDALONE";
  correlated_evidence: CorrelatedEvidenceItem[];
  recommended_action: string;
  module_route: string;
  created_at: string;
}

export interface GlobeStatistics {
  mode: GlobeMode;
  is_demo: boolean;
  total_events: number;
  high_risk_alerts: number;
  critical_alerts: number;
  countries_observed: number;
  endpoint_alerts: number;
  correlated_incidents: number;
  active_arcs: number;
  platform_incidents_total: number;
  category_distribution: Array<{
    category: GlobeEventCategory;
    label: string;
    count: number;
  }>;
  severity_distribution: Record<GlobeSeverity, number>;
  connection_status: string;
  geolocation_provider: {
    name: string;
    configured: boolean;
    status: string;
    cached_entries: number;
  };
  last_updated_at: string | null;
}

export interface GlobeCountryAggregate {
  country: string;
  country_code: string | null;
  event_count: number;
  high_risk_count: number;
  latitude: number;
  longitude: number;
  top_category: string;
}

export interface GlobeQueryFilters {
  mode: GlobeMode;
  category?: string;
  severity?: string;
  time_range?: string;
  include_historical?: boolean;
  search?: string;
  page?: number;
  limit?: number;
}

export interface GeoLookupResult {
  ip_address: string;
  status: "OK" | "PRIVATE" | "INVALID" | "UNCONFIGURED" | "UNAVAILABLE";
  latitude: number | null;
  longitude: number | null;
  city: string | null;
  region: string | null;
  country: string | null;
  country_code: string | null;
  isp: string | null;
  asn: string | null;
  organization: string | null;
  provider: string;
  cached: boolean;
  note: string;
}

const GLOBE_API_BASE = "/api/globe";

function toQuery(filters: GlobeQueryFilters): string {
  const p = new URLSearchParams();
  p.set("mode", filters.mode);
  if (filters.category && filters.category !== "ALL") p.set("category", filters.category);
  if (filters.severity && filters.severity !== "ALL") p.set("severity", filters.severity);
  if (filters.time_range && filters.time_range !== "all") p.set("time_range", filters.time_range);
  if (filters.include_historical !== undefined) p.set("include_historical", String(filters.include_historical));
  if (filters.search?.trim()) p.set("search", filters.search.trim());
  if (filters.page) p.set("page", String(filters.page));
  if (filters.limit) p.set("limit", String(filters.limit));
  return p.toString();
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const existingHeaders =
    init?.headers instanceof Headers
      ? Object.fromEntries(init.headers.entries())
      : (init?.headers as Record<string, string> | undefined);
  const res = await fetch(url, {
    ...init,
    credentials: "include",
    headers: buildAuthHeaders(existingHeaders),
  });
  if (!res.ok) {
    const payload = await res.json().catch(() => ({}));
    throw new Error(payload?.detail || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const globeApi = {
  events: (filters: GlobeQueryFilters) =>
    fetchJson<{
      mode: GlobeMode;
      is_demo: boolean;
      events: GlobeThreatEvent[];
      total: number;
      page: number;
      limit: number;
      has_more: boolean;
      last_updated_at: string | null;
      geo_disclaimer: string;
    }>(`${GLOBE_API_BASE}/events?${toQuery(filters)}`),

  statistics: (filters: GlobeQueryFilters) =>
    fetchJson<GlobeStatistics>(`${GLOBE_API_BASE}/statistics?${toQuery(filters)}`),

  eventDetail: (eventId: string) =>
    fetchJson<GlobeThreatEvent>(`${GLOBE_API_BASE}/event/${encodeURIComponent(eventId)}`),

  countries: (filters: GlobeQueryFilters) =>
    fetchJson<{
      mode: GlobeMode;
      countries: GlobeCountryAggregate[];
      count: number;
    }>(`${GLOBE_API_BASE}/countries?${toQuery(filters)}`),

  geolocateIp: (ip_address: string) =>
    fetchJson<GeoLookupResult>(`${GLOBE_API_BASE}/geolocate-ip`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip_address }),
    }),

  triggerDemoEvent: () =>
    fetchJson<GlobeThreatEvent>(`${GLOBE_API_BASE}/demo/trigger-event`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "DEMO" }),
    }),

  liveStreamUrl: (mode: GlobeMode) =>
    withStreamToken(`${GLOBE_API_BASE}/live?mode=${encodeURIComponent(mode)}`),
};
