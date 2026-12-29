import crypto from "node:crypto";
import net from "node:net";
import express, { type Request, type Response } from "express";

export type GlobeMode = "LIVE" | "DEMO";

export type GlobeEventCategory =
  | "ip_intel"
  | "email_phishing"
  | "sms_threat"
  | "caller_reputation"
  | "endpoint_alert"
  | "correlated_incident";

export type GlobeSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type GeoPrecision =
  | "APPROXIMATE_IP"
  | "CONSENT_GPS"
  | "DEMO_SYNTHETIC"
  | "UNAVAILABLE";

export type CorrelationStatus =
  | "CONFIRMED"
  | "POSSIBLE_ASSOCIATION"
  | "STANDALONE";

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
  geo_precision: GeoPrecision;
  geo_note: string;
  severity: GlobeSeverity;
  risk_score: number; // 0-100
  confidence_level: number; // 0-1
  status: "ACTIVE" | "INVESTIGATING" | "CONTAINED" | "RESOLVED" | "HISTORICAL";
  detection_source: string;
  title: string;
  summary: string;
  related_endpoint_id: string | null;
  related_incident_id: string | null;
  correlation_status: CorrelationStatus;
  correlated_evidence: CorrelatedEvidenceItem[];
  recommended_action: string;
  module_route: string;
  created_at: string;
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

export interface RawPlatformEvent {
  id: number | string;
  event_type: string;
  data_state: "LIVE" | "HISTORICAL" | "TEST";
  source: string;
  ip_address: string | null;
  latitude: number | null;
  longitude: number | null;
  country: string | null;
  region: string | null;
  city: string | null;
  isp: string | null;
  asn: string | null;
  is_vpn_or_proxy: boolean;
  is_hosting: boolean;
  dest_latitude: number | null;
  dest_longitude: number | null;
  dest_label: string | null;
  threat_classification: string;
  risk_score: number;
  severity: GlobeSeverity;
  confidence_level: number;
  summary: string;
  created_at: string;
}

export interface GlobeRouterHooks {
  getPlatformEvents: () => RawPlatformEvent[];
  getIncidentCount: () => number;
  addAudit?: (action: string, resource: string, details: string, actor?: string) => void;
  getCurrentUser?: (req: Request) => { username: string; email: string } | null;
}

export interface GlobeService {
  router: express.Router;
  onPlatformThreatEvent: (ev: RawPlatformEvent) => void;
}

const CATEGORY_LABELS: Record<GlobeEventCategory, string> = {
  ip_intel: "Suspicious IP",
  email_phishing: "Email Indicator",
  sms_threat: "SMS Threat",
  caller_reputation: "Caller Intel",
  endpoint_alert: "Endpoint Alert",
  correlated_incident: "Correlated Incident",
};

const CATEGORY_ROUTES: Record<GlobeEventCategory, string> = {
  ip_intel: "/ip",
  email_phishing: "/email",
  sms_threat: "/sms",
  caller_reputation: "/callers",
  endpoint_alert: "/esm/threats",
  correlated_incident: "/esm/incidents",
};

const CATEGORY_ACTIONS: Record<GlobeEventCategory, string> = {
  ip_intel: "Review ASN reputation, block indicator at perimeter if confirmed malicious, and check firewall logs for repeated connections.",
  email_phishing: "Quarantine matching messages, verify SPF/DKIM/DMARC alignment, and alert targeted recipients against credential entry.",
  sms_threat: "Advise users not to tap embedded links, submit sender ID to carrier abuse desk, and correlate linked domains.",
  caller_reputation: "Flag number in caller-reputation watch list and prompt step-up verification before approving sensitive payments.",
  endpoint_alert: "Inspect endpoint telemetry, verify active processes and patch state, and confirm authorization before host isolation.",
  correlated_incident: "Open unified incident dossier, validate linked cross-channel evidence, and follow containment playbook with audit sign-off.",
};

function isValidCoordinate(lat: unknown, lon: unknown): lat is number & typeof lon {
  return (
    typeof lat === "number" &&
    typeof lon === "number" &&
    Number.isFinite(lat) &&
    Number.isFinite(lon) &&
    lat >= -90 &&
    lat <= 90 &&
    lon >= -180 &&
    lon <= 180
  );
}

function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    if (ip.startsWith("10.") || ip.startsWith("127.") || ip.startsWith("0.") || ip.startsWith("169.254.") || ip.startsWith("192.168.")) {
      return true;
    }
    if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) return true;
    if (/^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./.test(ip)) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    return low === "::1" || low === "::" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:");
  }
  return false;
}

function normalizeCategory(rawType: string): GlobeEventCategory {
  const t = rawType.toLowerCase();
  if (t.includes("email") || t.includes("phish")) return "email_phishing";
  if (t.includes("sms")) return "sms_threat";
  if (t.includes("call") || t.includes("phone")) return "caller_reputation";
  if (t.includes("correlated") || t.includes("incident") || t.includes("fusion")) return "correlated_incident";
  if (t.includes("endpoint") || t.includes("esm") || t.includes("device")) return "endpoint_alert";
  return "ip_intel";
}

function parseMode(raw: unknown): GlobeMode {
  return String(raw ?? "DEMO").toUpperCase() === "LIVE" ? "LIVE" : "DEMO";
}

function parseTimeCutoff(range: unknown): number {
  const now = Date.now();
  switch (String(range ?? "all").toLowerCase()) {
    case "1h":
      return now - 3600_000;
    case "24h":
      return now - 24 * 3600_000;
    case "7d":
      return now - 7 * 24 * 3600_000;
    case "30d":
      return now - 30 * 24 * 3600_000;
    default:
      return 0;
  }
}

function createRateLimiter(maxRequests: number, windowMs: number) {
  const buckets = new Map<string, { count: number; resetAt: number }>();
  return (req: Request, res: Response, next: express.NextFunction) => {
    const key = req.ip || "local";
    const now = Date.now();
    const cur = buckets.get(key);
    if (!cur || cur.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (cur.count >= maxRequests) {
      res.status(429).json({ detail: "Rate limit exceeded. Please wait before retrying." });
      return;
    }
    cur.count += 1;
    next();
  };
}

// ---------------------------------------------------------------------------
// Synthetic DEMO Mode Dataset (clearly labeled, NEVER mixed into LIVE mode)
// ---------------------------------------------------------------------------

function buildDemoGlobeEvents(): GlobeThreatEvent[] {
  const now = Date.now();
  const minsAgo = (m: number) => new Date(now - m * 60_000).toISOString();

  return [
    {
      event_id: "DEMO-GLB-1001",
      event_category: "correlated_incident",
      category_label: CATEGORY_LABELS.correlated_incident,
      data_state: "DEMO",
      is_demo: true,
      indicator: "185.220.101.4",
      indicator_type: "INCIDENT",
      ip_address: "185.220.101.4",
      city: "Frankfurt",
      region: "Hesse",
      country: "Germany",
      country_code: "DE",
      latitude: 50.1109,
      longitude: 8.6821,
      dest_latitude: 19.076,
      dest_longitude: 72.8777,
      dest_label: "SOC-MUM · DEMO-EP-001",
      isp: "Demo Tor Exit Relay",
      asn: "AS205100",
      organization: "Synthetic Anonymizing Network",
      is_vpn_or_proxy: true,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo coordinates representing an approximate IP relay; never identifies a person.",
      severity: "CRITICAL",
      risk_score: 94,
      confidence_level: 0.91,
      status: "ACTIVE",
      detection_source: "CyberCraK Fusion + ESM Correlation (DEMO)",
      title: "Correlated Relay Traffic & Endpoint Alert",
      summary: "Synthetic demo correlation linking flagged anonymizing IP telemetry with suspicious outbound DNS queries on DEMO-EP-001 and a lookalike banking email.",
      related_endpoint_id: "DEMO-EP-001",
      related_incident_id: "DEMO-INC-001",
      correlation_status: "CONFIRMED",
      correlated_evidence: [
        { channel: "IP Intelligence", source_id: "DEMO-IP-1001", summary: "Anonymizing relay indicator flagged in demo watch list", confidence: 0.9, relation_type: "CONFIRMED" },
        { channel: "Endpoint Security", source_id: "DEMO-EP-001", summary: "Repeated outbound connection attempts observed in telemetry", confidence: 0.88, relation_type: "CONFIRMED" },
        { channel: "Email Intelligence", source_id: "DEMO-EML-44", summary: "Sender domain closely resembles partner bank domain", confidence: 0.72, relation_type: "POSSIBLE_ASSOCIATION" },
      ],
      recommended_action: "Keep DEMO-EP-001 under heightened triage, review outbound relay connections, and verify email header alignment before closing.",
      module_route: "/esm/incidents",
      created_at: minsAgo(6),
    },
    {
      event_id: "DEMO-GLB-1002",
      event_category: "ip_intel",
      category_label: CATEGORY_LABELS.ip_intel,
      data_state: "DEMO",
      is_demo: true,
      indicator: "45.133.1.22",
      indicator_type: "IP",
      ip_address: "45.133.1.22",
      city: "Amsterdam",
      region: "North Holland",
      country: "Netherlands",
      country_code: "NL",
      latitude: 52.3676,
      longitude: 4.9041,
      dest_latitude: 51.5072,
      dest_longitude: -0.1276,
      dest_label: "London Edge Gateway",
      isp: "Demo Hosting Provider BV",
      asn: "AS49981",
      organization: "Synthetic Bulletproof Hosting",
      is_vpn_or_proxy: true,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo IP geolocation (city-level approximation only).",
      severity: "HIGH",
      risk_score: 82,
      confidence_level: 0.86,
      status: "ACTIVE",
      detection_source: "IP Reputation Engine (DEMO)",
      title: "High-Risk Datacenter Proxy Probe",
      summary: "Synthetic demo event showing repeated credential-stuffing probes originating from a datacenter proxy range.",
      related_endpoint_id: "DEMO-EP-003",
      related_incident_id: null,
      correlation_status: "POSSIBLE_ASSOCIATION",
      correlated_evidence: [
        { channel: "IP Intelligence", source_id: "DEMO-IP-1002", summary: "Hosting ASN exhibits elevated abuse score in demo dataset", confidence: 0.86, relation_type: "CONFIRMED" },
        { channel: "Endpoint Security", source_id: "DEMO-EP-003", summary: "Unusual SSH login burst recorded within 10 minutes", confidence: 0.64, relation_type: "POSSIBLE_ASSOCIATION" },
      ],
      recommended_action: CATEGORY_ACTIONS.ip_intel,
      module_route: "/ip",
      created_at: minsAgo(18),
    },
    {
      event_id: "DEMO-GLB-1003",
      event_category: "email_phishing",
      category_label: CATEGORY_LABELS.email_phishing,
      data_state: "DEMO",
      is_demo: true,
      indicator: "secure-kyc-verify.example",
      indicator_type: "EMAIL",
      ip_address: "198.51.100.42",
      city: "Bucharest",
      region: "Bucharest",
      country: "Romania",
      country_code: "RO",
      latitude: 44.4268,
      longitude: 26.1025,
      dest_latitude: 28.6139,
      dest_longitude: 77.209,
      dest_label: "Delhi Corp Mail Relay",
      isp: "Demo Mail Relay Telecom",
      asn: "AS64512",
      organization: "RFC-5737 TEST-NET-2 (DEMO)",
      is_vpn_or_proxy: false,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Mapped from synthetic SMTP relay IP only — email addresses cannot be directly geolocated.",
      severity: "HIGH",
      risk_score: 79,
      confidence_level: 0.81,
      status: "INVESTIGATING",
      detection_source: "Email Header Analyzer (DEMO)",
      title: "SPF/DKIM Failed Phishing Relay",
      summary: "Synthetic demo alert: lookalike banking verification message routed via unaligned relay with urgency language.",
      related_endpoint_id: null,
      related_incident_id: "DEMO-INC-001",
      correlation_status: "POSSIBLE_ASSOCIATION",
      correlated_evidence: [
        { channel: "Email Intelligence", source_id: "DEMO-EML-1003", summary: "SPF softfail, DKIM missing, DMARC fail on demo header", confidence: 0.81, relation_type: "CONFIRMED" },
      ],
      recommended_action: CATEGORY_ACTIONS.email_phishing,
      module_route: "/email",
      created_at: minsAgo(34),
    },
    {
      event_id: "DEMO-GLB-1004",
      event_category: "endpoint_alert",
      category_label: CATEGORY_LABELS.endpoint_alert,
      data_state: "DEMO",
      is_demo: true,
      indicator: "DEMO-EP-002",
      indicator_type: "ENDPOINT",
      ip_address: "203.0.113.18",
      city: "San Francisco",
      region: "California",
      country: "United States",
      country_code: "US",
      latitude: 37.7749,
      longitude: -122.4194,
      dest_latitude: 37.3861,
      dest_longitude: -122.0839,
      dest_label: "SOC Telemetry Collector",
      isp: "Demo Enterprise Fiber",
      asn: "AS64513",
      organization: "RFC-5737 TEST-NET-3 (DEMO)",
      is_vpn_or_proxy: false,
      is_hosting: false,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic endpoint egress location approximation for demo visualization.",
      severity: "CRITICAL",
      risk_score: 88,
      confidence_level: 0.9,
      status: "ACTIVE",
      detection_source: "Endpoint Security Management (DEMO)",
      title: "Unauthorized Binary & Firewall Disabled",
      summary: "Synthetic demo alert: unsigned executable spawned outbound session after local firewall policy drift.",
      related_endpoint_id: "DEMO-EP-002",
      related_incident_id: "DEMO-INC-001",
      correlation_status: "CONFIRMED",
      correlated_evidence: [
        { channel: "Endpoint Security", source_id: "DEMO-EVT-204", summary: "Firewall compliance dropped to disabled state", confidence: 0.93, relation_type: "CONFIRMED" },
      ],
      recommended_action: CATEGORY_ACTIONS.endpoint_alert,
      module_route: "/esm/monitoring",
      created_at: minsAgo(48),
    },
    {
      event_id: "DEMO-GLB-1005",
      event_category: "sms_threat",
      category_label: CATEGORY_LABELS.sms_threat,
      data_state: "DEMO",
      is_demo: true,
      indicator: "VM-KYCSMS",
      indicator_type: "SMS_SENDER",
      ip_address: "192.0.2.88",
      city: "Singapore",
      region: "Central Singapore",
      country: "Singapore",
      country_code: "SG",
      latitude: 1.3521,
      longitude: 103.8198,
      dest_latitude: 12.9716,
      dest_longitude: 77.5946,
      dest_label: "Bengaluru Region",
      isp: "Demo Cloud Redirector",
      asn: "AS64514",
      organization: "RFC-5737 TEST-NET-1 (DEMO)",
      is_vpn_or_proxy: false,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Derived from synthetic landing URL host IP only — SMS senders are not directly geolocated.",
      severity: "HIGH",
      risk_score: 76,
      confidence_level: 0.78,
      status: "INVESTIGATING",
      detection_source: "SMS Threat Analyzer (DEMO)",
      title: "Shortened Smishing Link Campaign",
      summary: "Synthetic demo alert: SMS lure contained urgency text and a shortened URL resolving to a suspicious hosting node.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: CATEGORY_ACTIONS.sms_threat,
      module_route: "/sms",
      created_at: minsAgo(75),
    },
    {
      event_id: "DEMO-GLB-1006",
      event_category: "caller_reputation",
      category_label: CATEGORY_LABELS.caller_reputation,
      data_state: "DEMO",
      is_demo: true,
      indicator: "+91-98765-DEMO",
      indicator_type: "PHONE",
      ip_address: null,
      city: "Mumbai",
      region: "Maharashtra",
      country: "India",
      country_code: "IN",
      latitude: 19.076,
      longitude: 72.8777,
      dest_latitude: null,
      dest_longitude: null,
      dest_label: null,
      isp: "Numbering Plan Region (DEMO)",
      asn: null,
      organization: "Synthetic Telecom Circle",
      is_vpn_or_proxy: false,
      is_hosting: false,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Approximate telecom numbering region only; phone numbers do not indicate caller physical location.",
      severity: "MEDIUM",
      risk_score: 64,
      confidence_level: 0.62,
      status: "ACTIVE",
      detection_source: "Caller Reputation Engine (DEMO)",
      title: "Impersonation Call Pattern Flagged",
      summary: "Synthetic demo event: repeated KYC impersonation reports associated with a payment session warning.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "POSSIBLE_ASSOCIATION",
      correlated_evidence: [
        { channel: "Caller Intelligence", source_id: "DEMO-CLR-1006", summary: "Multiple synthetic community spam reports", confidence: 0.62, relation_type: "POSSIBLE_ASSOCIATION" },
      ],
      recommended_action: CATEGORY_ACTIONS.caller_reputation,
      module_route: "/callers",
      created_at: minsAgo(110),
    },
    {
      event_id: "DEMO-GLB-1007",
      event_category: "ip_intel",
      category_label: CATEGORY_LABELS.ip_intel,
      data_state: "DEMO",
      is_demo: true,
      indicator: "198.51.100.120",
      indicator_type: "IP",
      ip_address: "198.51.100.120",
      city: "Tokyo",
      region: "Tokyo",
      country: "Japan",
      country_code: "JP",
      latitude: 35.6762,
      longitude: 139.6503,
      dest_latitude: 37.7749,
      dest_longitude: -122.4194,
      dest_label: "US-West API Edge",
      isp: "Demo Cloud Transit",
      asn: "AS64515",
      organization: "RFC-5737 TEST-NET-2 (DEMO)",
      is_vpn_or_proxy: true,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo geolocation for testing arc rendering.",
      severity: "MEDIUM",
      risk_score: 58,
      confidence_level: 0.74,
      status: "ACTIVE",
      detection_source: "IP Reputation Engine (DEMO)",
      title: "Automated API Enumeration Sweep",
      summary: "Synthetic demo alert: low-volume distributed scanning observed against public login routes.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: CATEGORY_ACTIONS.ip_intel,
      module_route: "/ip",
      created_at: minsAgo(160),
    },
    {
      event_id: "DEMO-GLB-1008",
      event_category: "endpoint_alert",
      category_label: CATEGORY_LABELS.endpoint_alert,
      data_state: "DEMO",
      is_demo: true,
      indicator: "DEMO-EP-005",
      indicator_type: "ENDPOINT",
      ip_address: "203.0.113.71",
      city: "London",
      region: "Greater London",
      country: "United Kingdom",
      country_code: "GB",
      latitude: 51.5072,
      longitude: -0.1276,
      dest_latitude: 50.1109,
      dest_longitude: 8.6821,
      dest_label: "Frankfurt Relay Indicator",
      isp: "Demo Corporate Broadband",
      asn: "AS64516",
      organization: "RFC-5737 TEST-NET-3 (DEMO)",
      is_vpn_or_proxy: false,
      is_hosting: false,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic endpoint egress location approximation for demo visualization.",
      severity: "HIGH",
      risk_score: 73,
      confidence_level: 0.82,
      status: "INVESTIGATING",
      detection_source: "Endpoint Security Management (DEMO)",
      title: "Outdated OpenSSL Package Exposure",
      summary: "Synthetic demo alert: monitored Linux host reported vulnerable library exposure matching active CVE advisories.",
      related_endpoint_id: "DEMO-EP-005",
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: "Schedule explicitly authorized patch maintenance via Endpoint Vulnerability Management.",
      module_route: "/esm/vulnerabilities",
      created_at: minsAgo(230),
    },
    {
      event_id: "DEMO-GLB-1009",
      event_category: "ip_intel",
      category_label: CATEGORY_LABELS.ip_intel,
      data_state: "DEMO",
      is_demo: true,
      indicator: "192.0.2.155",
      indicator_type: "IP",
      ip_address: "192.0.2.155",
      city: "São Paulo",
      region: "São Paulo",
      country: "Brazil",
      country_code: "BR",
      latitude: -23.5505,
      longitude: -46.6333,
      dest_latitude: 40.7128,
      dest_longitude: -74.006,
      dest_label: "NYC Financial Edge",
      isp: "Demo Regional Carrier",
      asn: "AS64517",
      organization: "RFC-5737 TEST-NET-1 (DEMO)",
      is_vpn_or_proxy: true,
      is_hosting: false,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo geolocation.",
      severity: "LOW",
      risk_score: 36,
      confidence_level: 0.59,
      status: "HISTORICAL",
      detection_source: "IP Reputation Engine (DEMO)",
      title: "VPN Login Outside Normal Window",
      summary: "Synthetic demo historical event: single login attempt from a known commercial VPN egress point.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: "Confirm travel status with account owner if activity recurs.",
      module_route: "/ip",
      created_at: minsAgo(480),
    },
    {
      event_id: "DEMO-GLB-1010",
      event_category: "email_phishing",
      category_label: CATEGORY_LABELS.email_phishing,
      data_state: "DEMO",
      is_demo: true,
      indicator: "invoice-alert.example",
      indicator_type: "EMAIL",
      ip_address: "198.51.100.205",
      city: "Sydney",
      region: "New South Wales",
      country: "Australia",
      country_code: "AU",
      latitude: -33.8688,
      longitude: 151.2093,
      dest_latitude: 1.3521,
      dest_longitude: 103.8198,
      dest_label: "APAC Mail Gateway",
      isp: "Demo APAC Hosting",
      asn: "AS64518",
      organization: "RFC-5737 TEST-NET-2 (DEMO)",
      is_vpn_or_proxy: false,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic SMTP relay IP approximation.",
      severity: "MEDIUM",
      risk_score: 54,
      confidence_level: 0.71,
      status: "ACTIVE",
      detection_source: "Email Header Analyzer (DEMO)",
      title: "Reply-To Domain Mismatch",
      summary: "Synthetic demo event: invoice lure email flagged for mismatched Reply-To domain and suspicious link TLD.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: CATEGORY_ACTIONS.email_phishing,
      module_route: "/email",
      created_at: minsAgo(620),
    },
    {
      event_id: "DEMO-GLB-1011",
      event_category: "correlated_incident",
      category_label: CATEGORY_LABELS.correlated_incident,
      data_state: "DEMO",
      is_demo: true,
      indicator: "203.0.113.200",
      indicator_type: "INCIDENT",
      ip_address: "203.0.113.200",
      city: "New York",
      region: "New York",
      country: "United States",
      country_code: "US",
      latitude: 40.7128,
      longitude: -74.006,
      dest_latitude: 51.5072,
      dest_longitude: -0.1276,
      dest_label: "London Endpoint Cluster",
      isp: "Demo Transit Backbone",
      asn: "AS64519",
      organization: "RFC-5737 TEST-NET-3 (DEMO)",
      is_vpn_or_proxy: true,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo coordinates representing a possible C2 relay association.",
      severity: "CRITICAL",
      risk_score: 91,
      confidence_level: 0.87,
      status: "ACTIVE",
      detection_source: "Cross-Channel Correlation Engine (DEMO)",
      title: "Cross-Border Account Takeover Pattern",
      summary: "Synthetic demo incident linking SMS lure clicks, proxy authentication attempts, and high-value transfer hesitation signals.",
      related_endpoint_id: "DEMO-EP-006",
      related_incident_id: "DEMO-INC-002",
      correlation_status: "CONFIRMED",
      correlated_evidence: [
        { channel: "SMS Intelligence", source_id: "DEMO-SMS-21", summary: "Credential lure clicked prior to login burst", confidence: 0.84, relation_type: "POSSIBLE_ASSOCIATION" },
        { channel: "IP Intelligence", source_id: "DEMO-IP-1011", summary: "VPN egress node matched anomalous session", confidence: 0.89, relation_type: "CONFIRMED" },
        { channel: "Behaviour Engine", source_id: "DEMO-BEH-09", summary: "Coached transfer pacing indicators detected", confidence: 0.77, relation_type: "POSSIBLE_ASSOCIATION" },
      ],
      recommended_action: CATEGORY_ACTIONS.correlated_incident,
      module_route: "/investigations",
      created_at: minsAgo(90),
    },
    {
      event_id: "DEMO-GLB-1012",
      event_category: "ip_intel",
      category_label: CATEGORY_LABELS.ip_intel,
      data_state: "DEMO",
      is_demo: true,
      indicator: "192.0.2.44",
      indicator_type: "IP",
      ip_address: "192.0.2.44",
      city: "Dubai",
      region: "Dubai",
      country: "United Arab Emirates",
      country_code: "AE",
      latitude: 25.2048,
      longitude: 55.2708,
      dest_latitude: 19.076,
      dest_longitude: 72.8777,
      dest_label: "Mumbai Payment Gateway",
      isp: "Demo Gulf Cloud",
      asn: "AS64520",
      organization: "RFC-5737 TEST-NET-1 (DEMO)",
      is_vpn_or_proxy: false,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo geolocation.",
      severity: "LOW",
      risk_score: 29,
      confidence_level: 0.68,
      status: "HISTORICAL",
      detection_source: "IP Reputation Engine (DEMO)",
      title: "Routine Cloud Health Probe",
      summary: "Synthetic demo historical observation of low-risk cloud crawler traffic.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: "No immediate action required; continue baseline monitoring.",
      module_route: "/ip",
      created_at: minsAgo(1440),
    },
    {
      event_id: "DEMO-GLB-1013",
      event_category: "endpoint_alert",
      category_label: CATEGORY_LABELS.endpoint_alert,
      data_state: "DEMO",
      is_demo: true,
      indicator: "DEMO-EP-007",
      indicator_type: "ENDPOINT",
      ip_address: "198.51.100.77",
      city: "Toronto",
      region: "Ontario",
      country: "Canada",
      country_code: "CA",
      latitude: 43.6532,
      longitude: -79.3832,
      dest_latitude: 40.7128,
      dest_longitude: -74.006,
      dest_label: "North America SOC Hub",
      isp: "Demo North Fiber",
      asn: "AS64521",
      organization: "RFC-5737 TEST-NET-2 (DEMO)",
      is_vpn_or_proxy: false,
      is_hosting: false,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo endpoint egress location.",
      severity: "MEDIUM",
      risk_score: 48,
      confidence_level: 0.76,
      status: "ACTIVE",
      detection_source: "Endpoint Security Management (DEMO)",
      title: "Disk Encryption Compliance Warning",
      summary: "Synthetic demo alert: endpoint reported missing FileVault/BitLocker attestation check.",
      related_endpoint_id: "DEMO-EP-007",
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: "Enable full-disk encryption policy and re-verify compliance status.",
      module_route: "/esm/compliance",
      created_at: minsAgo(200),
    },
    {
      event_id: "DEMO-GLB-1014",
      event_category: "sms_threat",
      category_label: CATEGORY_LABELS.sms_threat,
      data_state: "DEMO",
      is_demo: true,
      indicator: "AX-REWARD",
      indicator_type: "SMS_SENDER",
      ip_address: "203.0.113.104",
      city: "Johannesburg",
      region: "Gauteng",
      country: "South Africa",
      country_code: "ZA",
      latitude: -26.2041,
      longitude: 28.0473,
      dest_latitude: 51.5072,
      dest_longitude: -0.1276,
      dest_label: "EMEA Telco Relay",
      isp: "Demo Mobile Gateway",
      asn: "AS64522",
      organization: "RFC-5737 TEST-NET-3 (DEMO)",
      is_vpn_or_proxy: false,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Approximate redirector host IP only (demo synthetic).",
      severity: "MEDIUM",
      risk_score: 61,
      confidence_level: 0.69,
      status: "ACTIVE",
      detection_source: "SMS Threat Analyzer (DEMO)",
      title: "Prize Lure Smishing Redirect",
      summary: "Synthetic demo alert: financial lure message referencing a newly registered .top domain.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: CATEGORY_ACTIONS.sms_threat,
      module_route: "/sms",
      created_at: minsAgo(310),
    },
    {
      event_id: "DEMO-GLB-1015",
      event_category: "ip_intel",
      category_label: CATEGORY_LABELS.ip_intel,
      data_state: "DEMO",
      is_demo: true,
      indicator: "45.133.1.99",
      indicator_type: "IP",
      ip_address: "45.133.1.99",
      city: "Seoul",
      region: "Seoul",
      country: "South Korea",
      country_code: "KR",
      latitude: 37.5665,
      longitude: 126.978,
      dest_latitude: 35.6762,
      dest_longitude: 139.6503,
      dest_label: "Tokyo Relay Node",
      isp: "Demo Hosting KR",
      asn: "AS64523",
      organization: "Synthetic Hosting Cluster",
      is_vpn_or_proxy: true,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo geolocation.",
      severity: "HIGH",
      risk_score: 78,
      confidence_level: 0.83,
      status: "ACTIVE",
      detection_source: "IP Reputation Engine (DEMO)",
      title: "Credential Spraying Burst",
      summary: "Synthetic demo event: elevated failed authentication volume originating from proxy infrastructure.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: CATEGORY_ACTIONS.ip_intel,
      module_route: "/ip",
      created_at: minsAgo(42),
    },
    {
      event_id: "DEMO-GLB-1016",
      event_category: "ip_intel",
      category_label: CATEGORY_LABELS.ip_intel,
      data_state: "DEMO",
      is_demo: true,
      indicator: "198.51.100.14",
      indicator_type: "IP",
      ip_address: "198.51.100.14",
      city: "Stockholm",
      region: "Stockholm",
      country: "Sweden",
      country_code: "SE",
      latitude: 59.3293,
      longitude: 18.0686,
      dest_latitude: 52.3676,
      dest_longitude: 4.9041,
      dest_label: "Amsterdam Proxy Cluster",
      isp: "Demo Nordic Cloud",
      asn: "AS64524",
      organization: "RFC-5737 TEST-NET-2 (DEMO)",
      is_vpn_or_proxy: true,
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Synthetic demo geolocation.",
      severity: "LOW",
      risk_score: 34,
      confidence_level: 0.65,
      status: "HISTORICAL",
      detection_source: "IP Reputation Engine (DEMO)",
      title: "TOR Bridge Discovery Scan",
      summary: "Synthetic demo historical port-sweep event.",
      related_endpoint_id: null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: "Monitor trend and enforce rate limits on public endpoints.",
      module_route: "/ip",
      created_at: minsAgo(900),
    },
  ];
}

const DEMO_SIMULATION_POOL: Array<{
  category: GlobeEventCategory;
  city: string;
  country: string;
  country_code: string;
  lat: number;
  lon: number;
  dest_lat: number;
  dest_lon: number;
  dest_label: string;
  ip: string;
  title: string;
  severity: GlobeSeverity;
  score: number;
}> = [
  { category: "ip_intel", city: "Paris", country: "France", country_code: "FR", lat: 48.8566, lon: 2.3522, dest_lat: 50.1109, dest_lon: 8.6821, dest_label: "Frankfurt Gateway", ip: "192.0.2.211", title: "Live Demo: Proxy Probe Burst", severity: "HIGH", score: 77 },
  { category: "endpoint_alert", city: "Bengaluru", country: "India", country_code: "IN", lat: 12.9716, lon: 77.5946, dest_lat: 19.076, dest_lon: 72.8777, dest_label: "Mumbai SOC Hub", ip: "203.0.113.55", title: "Live Demo: Suspicious Script Execution", severity: "CRITICAL", score: 89 },
  { category: "email_phishing", city: "Chicago", country: "United States", country_code: "US", lat: 41.8781, lon: -87.6298, dest_lat: 40.7128, dest_lon: -74.006, dest_label: "NYC Mail Filter", ip: "198.51.100.89", title: "Live Demo: Lookalike Domain Relay", severity: "HIGH", score: 74 },
  { category: "sms_threat", city: "Jakarta", country: "Indonesia", country_code: "ID", lat: -6.2088, lon: 106.8456, dest_lat: 1.3521, dest_lon: 103.8198, dest_label: "Singapore Hub", ip: "192.0.2.177", title: "Live Demo: OTP Lure Redirect", severity: "MEDIUM", score: 63 },
  { category: "correlated_incident", city: "Zurich", country: "Switzerland", country_code: "CH", lat: 47.3769, lon: 8.5417, dest_lat: 51.5072, dest_lon: -0.1276, dest_label: "London Core", ip: "203.0.113.199", title: "Live Demo: Correlated Multi-Channel Alert", severity: "CRITICAL", score: 93 },
];

export function createGlobeService(hooks: GlobeRouterHooks): GlobeService {
  const router = express.Router();
  const demoEvents: GlobeThreatEvent[] = buildDemoGlobeEvents();
  const liveEvents: GlobeThreatEvent[] = [];
  const geoCache = new Map<string, { expiresAt: number; result: GeoLookupResult }>();
  const sseClients = new Set<{ res: Response; mode: GlobeMode }>();

  let lastLiveUpdateAt: string | null = null;
  let lastDemoUpdateAt: string = new Date().toISOString();
  let demoCounter = 1017;
  let simIndex = 0;

  const geoLimiter = createRateLimiter(30, 60_000);
  const simLimiter = createRateLimiter(20, 60_000);

  async function geolocateIpServerSide(rawIp: string): Promise<GeoLookupResult> {
    const ip = rawIp.trim();
    if (!net.isIP(ip)) {
      return {
        ip_address: ip,
        status: "INVALID",
        latitude: null,
        longitude: null,
        city: null,
        region: null,
        country: null,
        country_code: null,
        isp: null,
        asn: null,
        organization: null,
        provider: "none",
        cached: false,
        note: "Invalid IPv4 or IPv6 address syntax.",
      };
    }

    if (isPrivateOrReservedIp(ip)) {
      return {
        ip_address: ip,
        status: "PRIVATE",
        latitude: null,
        longitude: null,
        city: null,
        region: null,
        country: null,
        country_code: null,
        isp: "Private/Reserved Network",
        asn: "PRIVATE",
        organization: "Non-routable IP range",
        provider: "local-validator",
        cached: false,
        note: "Private, loopback, or link-local IP addresses cannot be geolocated.",
      };
    }

    const cached = geoCache.get(ip);
    if (cached && cached.expiresAt > Date.now()) {
      return { ...cached.result, cached: true };
    }

    const token = process.env.IPINFO_TOKEN?.trim();
    if (!token) {
      return {
        ip_address: ip,
        status: "UNCONFIGURED",
        latitude: null,
        longitude: null,
        city: null,
        region: null,
        country: null,
        country_code: null,
        isp: null,
        asn: null,
        organization: null,
        provider: "ipinfo (unconfigured)",
        cached: false,
        note: "Add IPINFO_TOKEN in Settings > Secrets to enable live server-side IP geolocation.",
      };
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 4000);
      const url = `https://ipinfo.io/${encodeURIComponent(ip)}/json?token=${encodeURIComponent(token)}`;
      const upstream = await fetch(url, { signal: controller.signal });
      clearTimeout(timeout);

      if (!upstream.ok) {
        return {
          ip_address: ip,
          status: "UNAVAILABLE",
          latitude: null,
          longitude: null,
          city: null,
          region: null,
          country: null,
          country_code: null,
          isp: null,
          asn: null,
          organization: null,
          provider: "ipinfo",
          cached: false,
          note: `Geolocation provider returned HTTP ${upstream.status}.`,
        };
      }

      const data = (await upstream.json()) as Record<string, unknown>;
      const locParts = typeof data.loc === "string" ? data.loc.split(",") : [];
      const lat = locParts.length === 2 ? Number(locParts[0]) : NaN;
      const lon = locParts.length === 2 ? Number(locParts[1]) : NaN;
      if (!isValidCoordinate(lat, lon)) {
        return {
          ip_address: ip,
          status: "UNAVAILABLE",
          latitude: null,
          longitude: null,
          city: null,
          region: null,
          country: null,
          country_code: null,
          isp: null,
          asn: null,
          organization: null,
          provider: "ipinfo",
          cached: false,
          note: "Provider did not return valid coordinates for this IP.",
        };
      }

      const orgRaw = typeof data.org === "string" ? data.org : null;
      const asnMatch = orgRaw?.match(/^(AS\d+)\s*(.*)$/i);
      const result: GeoLookupResult = {
        ip_address: ip,
        status: "OK",
        latitude: lat,
        longitude: lon,
        city: typeof data.city === "string" ? data.city : null,
        region: typeof data.region === "string" ? data.region : null,
        country: typeof data.country === "string" ? data.country : null,
        country_code: typeof data.country === "string" ? data.country.toUpperCase() : null,
        isp: asnMatch ? asnMatch[2] || orgRaw : orgRaw,
        asn: asnMatch ? asnMatch[1] : null,
        organization: orgRaw,
        provider: "ipinfo",
        cached: false,
        note: "Approximate city-level IP geolocation; never identifies an exact device or person.",
      };

      geoCache.set(ip, { expiresAt: Date.now() + 3600_000, result });
      return result;
    } catch {
      return {
        ip_address: ip,
        status: "UNAVAILABLE",
        latitude: null,
        longitude: null,
        city: null,
        region: null,
        country: null,
        country_code: null,
        isp: null,
        asn: null,
        organization: null,
        provider: "ipinfo",
        cached: false,
        note: "IP geolocation service timed out or could not be reached.",
      };
    }
  }

  function broadcastEvent(ev: GlobeThreatEvent, mode: GlobeMode) {
    const payload = `event: globe_event\ndata: ${JSON.stringify(ev)}\n\n`;
    for (const client of sseClients) {
      if (client.mode !== mode) continue;
      try {
        client.res.write(payload);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  function convertRawPlatformEvent(raw: RawPlatformEvent): GlobeThreatEvent | null {
    if (raw.data_state === "TEST") return null;
    if (!isValidCoordinate(raw.latitude, raw.longitude)) return null;

    const category = normalizeCategory(raw.event_type);
    const eventId = `LIVE-GLB-${raw.id}`;
    const hasDest = isValidCoordinate(raw.dest_latitude, raw.dest_longitude);
    const riskPct = raw.risk_score <= 1 ? Math.round(raw.risk_score * 100) : Math.round(Math.min(100, raw.risk_score));

    return {
      event_id: eventId,
      event_category: category,
      category_label: CATEGORY_LABELS[category],
      data_state: raw.data_state === "HISTORICAL" ? "HISTORICAL" : "LIVE",
      is_demo: false,
      indicator: raw.ip_address || raw.threat_classification,
      indicator_type: raw.ip_address ? "IP" : category === "endpoint_alert" ? "ENDPOINT" : "INCIDENT",
      ip_address: raw.ip_address,
      city: raw.city,
      region: raw.region,
      country: raw.country,
      country_code: raw.country && raw.country.length === 2 ? raw.country.toUpperCase() : null,
      latitude: raw.latitude,
      longitude: raw.longitude,
      dest_latitude: hasDest ? raw.dest_latitude : null,
      dest_longitude: hasDest ? raw.dest_longitude : null,
      dest_label: raw.dest_label,
      isp: raw.isp,
      asn: raw.asn,
      organization: raw.isp,
      is_vpn_or_proxy: Boolean(raw.is_vpn_or_proxy),
      is_hosting: Boolean(raw.is_hosting),
      geo_precision: raw.event_type === "location_share" ? "CONSENT_GPS" : "APPROXIMATE_IP",
      geo_note:
        raw.event_type === "location_share"
          ? "Explicit consent-based geolocation submitted by authorized session."
          : "Approximate IP geolocation; never represents an exact physical location or individual.",
      severity: raw.severity,
      risk_score: riskPct,
      confidence_level: Number(Math.max(0, Math.min(1, raw.confidence_level)).toFixed(2)),
      status: raw.data_state === "HISTORICAL" ? "HISTORICAL" : "ACTIVE",
      detection_source: raw.source,
      title: raw.threat_classification.replace(/_/g, " "),
      summary: raw.summary,
      related_endpoint_id: category === "endpoint_alert" ? raw.threat_classification : null,
      related_incident_id: null,
      correlation_status: "STANDALONE",
      correlated_evidence: [],
      recommended_action: CATEGORY_ACTIONS[category],
      module_route: CATEGORY_ROUTES[category],
      created_at: raw.created_at,
    };
  }

  function onPlatformThreatEvent(raw: RawPlatformEvent) {
    // Only plot LIVE/HISTORICAL events with verified valid coordinates — never fabricate coordinates
    if (raw.data_state === "TEST") return;

    const pushLive = (mapped: GlobeThreatEvent) => {
      if (liveEvents.some((e) => e.event_id === mapped.event_id)) return;
      liveEvents.unshift(mapped);
      if (liveEvents.length > 500) liveEvents.length = 500;
      lastLiveUpdateAt = mapped.created_at;
      broadcastEvent(mapped, "LIVE");
    };

    const direct = convertRawPlatformEvent(raw);
    if (direct) {
      pushLive(direct);
      return;
    }

    // Attempt server-side geolocation enrichment ONLY when IPINFO_TOKEN is configured and IP is public
    if (raw.ip_address && process.env.IPINFO_TOKEN && net.isIP(raw.ip_address) && !isPrivateOrReservedIp(raw.ip_address)) {
      void geolocateIpServerSide(raw.ip_address).then((geo) => {
        if (geo.status === "OK" && isValidCoordinate(geo.latitude, geo.longitude)) {
          const enriched: RawPlatformEvent = {
            ...raw,
            latitude: geo.latitude,
            longitude: geo.longitude,
            city: geo.city,
            region: geo.region,
            country: geo.country,
            isp: geo.isp,
            asn: geo.asn,
          };
          const mapped = convertRawPlatformEvent(enriched);
          if (mapped) pushLive(mapped);
        }
      });
    }
  }

  function eventsForMode(mode: GlobeMode): GlobeThreatEvent[] {
    if (mode === "DEMO") return demoEvents;
    // Also pick up any pre-existing platform LIVE/HISTORICAL events that already have valid coordinates
    const byId = new Map<string, GlobeThreatEvent>();
    for (const ev of liveEvents) byId.set(ev.event_id, ev);
    for (const raw of hooks.getPlatformEvents()) {
      const mapped = convertRawPlatformEvent(raw);
      if (mapped && !byId.has(mapped.event_id)) byId.set(mapped.event_id, mapped);
    }
    return Array.from(byId.values()).sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  function applyFilters(items: GlobeThreatEvent[], query: Request["query"]): GlobeThreatEvent[] {
    const category = String(query.category ?? "ALL").toLowerCase();
    const severity = String(query.severity ?? "ALL").toUpperCase();
    const cutoff = parseTimeCutoff(query.time_range);
    const includeHistorical = String(query.include_historical ?? "true").toLowerCase() !== "false";
    const search = String(query.search ?? "").trim().toLowerCase();

    return items.filter((ev) => {
      if (!includeHistorical && ev.data_state === "HISTORICAL") return false;
      if (category !== "all" && ev.event_category !== category) return false;
      if (severity !== "ALL" && ev.severity !== severity) return false;
      if (cutoff > 0 && new Date(ev.created_at).getTime() < cutoff) return false;
      if (search) {
        const hay = [
          ev.event_id,
          ev.city,
          ev.country,
          ev.country_code,
          ev.ip_address,
          ev.indicator,
          ev.title,
          ev.organization,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });
  }

  // ---------------------------------------------------------------------------
  // REST & SSE Endpoints
  // ---------------------------------------------------------------------------

  // GET /events — paginated, filtered threat events with valid coordinates
  router.get("/events", (req, res) => {
    const mode = parseMode(req.query.mode);
    const page = Math.max(1, Number(req.query.page ?? 1) || 1);
    const limit = Math.min(200, Math.max(1, Number(req.query.limit ?? 100) || 100));

    const all = applyFilters(eventsForMode(mode), req.query);
    const start = (page - 1) * limit;
    const paged = all.slice(start, start + limit);

    res.json({
      mode,
      is_demo: mode === "DEMO",
      events: paged,
      total: all.length,
      page,
      limit,
      has_more: start + limit < all.length,
      last_updated_at: mode === "DEMO" ? lastDemoUpdateAt : lastLiveUpdateAt,
      geo_disclaimer: "All IP-based locations are approximate (city/region level) and never represent an exact physical location or individual.",
    });
  });

  // GET /statistics — computed dynamically from active mode records
  router.get("/statistics", (req, res) => {
    const mode = parseMode(req.query.mode);
    const items = applyFilters(eventsForMode(mode), req.query);

    const categoryCounts: Record<GlobeEventCategory, number> = {
      ip_intel: 0,
      email_phishing: 0,
      sms_threat: 0,
      caller_reputation: 0,
      endpoint_alert: 0,
      correlated_incident: 0,
    };
    const severityCounts: Record<GlobeSeverity, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    const countrySet = new Set<string>();

    for (const ev of items) {
      categoryCounts[ev.event_category] += 1;
      severityCounts[ev.severity] += 1;
      if (ev.country) countrySet.add(ev.country);
    }

    const geoConfigured = Boolean(process.env.IPINFO_TOKEN?.trim());

    res.json({
      mode,
      is_demo: mode === "DEMO",
      total_events: items.length,
      high_risk_alerts: severityCounts.CRITICAL + severityCounts.HIGH,
      critical_alerts: severityCounts.CRITICAL,
      countries_observed: countrySet.size,
      endpoint_alerts: categoryCounts.endpoint_alert,
      correlated_incidents: categoryCounts.correlated_incident,
      active_arcs: items.filter((e) => e.dest_latitude != null && e.dest_longitude != null).length,
      platform_incidents_total: hooks.getIncidentCount(),
      category_distribution: Object.entries(categoryCounts).map(([category, count]) => ({
        category,
        label: CATEGORY_LABELS[category as GlobeEventCategory],
        count,
      })),
      severity_distribution: severityCounts,
      connection_status: mode === "DEMO" ? "DEMO_SANDBOX" : "LIVE_STREAM_READY",
      geolocation_provider: {
        name: "IPinfo",
        configured: geoConfigured,
        status: geoConfigured ? "CONNECTED" : "NOT_CONFIGURED",
        cached_entries: geoCache.size,
      },
      last_updated_at: mode === "DEMO" ? lastDemoUpdateAt : lastLiveUpdateAt,
    });
  });

  // GET /event/:eventId — detailed event + linked correlation evidence
  router.get("/event/:eventId", (req, res) => {
    const id = req.params.eventId;
    const found =
      demoEvents.find((e) => e.event_id === id) ??
      eventsForMode("LIVE").find((e) => e.event_id === id);

    if (!found) {
      res.status(404).json({ detail: `Globe event '${id}' not found.` });
      return;
    }
    res.json(found);
  });

  // GET /countries — country-level threat aggregates
  router.get("/countries", (req, res) => {
    const mode = parseMode(req.query.mode);
    const items = applyFilters(eventsForMode(mode), req.query);
    const byCountry = new Map<
      string,
      {
        country: string;
        country_code: string | null;
        event_count: number;
        high_risk_count: number;
        lat_sum: number;
        lon_sum: number;
        categories: Map<GlobeEventCategory, number>;
      }
    >();

    for (const ev of items) {
      const name = ev.country || "Unknown";
      let entry = byCountry.get(name);
      if (!entry) {
        entry = {
          country: name,
          country_code: ev.country_code,
          event_count: 0,
          high_risk_count: 0,
          lat_sum: 0,
          lon_sum: 0,
          categories: new Map(),
        };
        byCountry.set(name, entry);
      }
      entry.event_count += 1;
      if (ev.severity === "HIGH" || ev.severity === "CRITICAL") entry.high_risk_count += 1;
      entry.lat_sum += ev.latitude;
      entry.lon_sum += ev.longitude;
      entry.categories.set(ev.event_category, (entry.categories.get(ev.event_category) ?? 0) + 1);
    }

    const countries = Array.from(byCountry.values())
      .map((c) => {
        let topCat: GlobeEventCategory = "ip_intel";
        let topCount = -1;
        for (const [cat, cnt] of c.categories.entries()) {
          if (cnt > topCount) {
            topCat = cat;
            topCount = cnt;
          }
        }
        return {
          country: c.country,
          country_code: c.country_code,
          event_count: c.event_count,
          high_risk_count: c.high_risk_count,
          latitude: Number((c.lat_sum / c.event_count).toFixed(4)),
          longitude: Number((c.lon_sum / c.event_count).toFixed(4)),
          top_category: CATEGORY_LABELS[topCat],
        };
      })
      .sort((a, b) => b.event_count - a.event_count);

    res.json({
      mode,
      countries,
      count: countries.length,
    });
  });

  // GET /live — SSE real-time stream strictly isolated by mode
  router.get("/live", (req, res) => {
    const mode = parseMode(req.query.mode ?? "LIVE");
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    res.write(
      `event: connected\ndata: ${JSON.stringify({
        status: "connected",
        mode,
        timestamp: new Date().toISOString(),
        geolocation_configured: Boolean(process.env.IPINFO_TOKEN?.trim()),
      })}\n\n`,
    );

    const client = { res, mode };
    sseClients.add(client);

    const keepAlive = setInterval(() => {
      try {
        res.write(": keepalive\n\n");
      } catch {
        clearInterval(keepAlive);
        sseClients.delete(client);
      }
    }, 25000);

    req.on("close", () => {
      clearInterval(keepAlive);
      sseClients.delete(client);
    });
  });

  // POST /geolocate-ip — server-side cached IP geolocation (never exposes API keys)
  router.post("/geolocate-ip", geoLimiter, async (req, res) => {
    const ip = String(req.body?.ip_address ?? "").trim();
    if (!ip || ip.length > 64) {
      res.status(400).json({ detail: "Please provide a valid IP address." });
      return;
    }
    const result = await geolocateIpServerSide(ip);
    res.json(result);
  });

  // POST /demo/trigger-event — strictly DEMO mode only (never mixes into LIVE)
  router.post("/demo/trigger-event", simLimiter, (req, res) => {
    const requestedMode = String(req.body?.mode ?? "DEMO").toUpperCase();
    if (requestedMode !== "DEMO") {
      res.status(400).json({ detail: "Synthetic globe events are strictly restricted to DEMO mode." });
      return;
    }

    const template = DEMO_SIMULATION_POOL[simIndex % DEMO_SIMULATION_POOL.length];
    simIndex += 1;
    const nowIso = new Date().toISOString();

    const ev: GlobeThreatEvent = {
      event_id: `DEMO-GLB-${demoCounter++}`,
      event_category: template.category,
      category_label: CATEGORY_LABELS[template.category],
      data_state: "DEMO",
      is_demo: true,
      indicator: template.ip,
      indicator_type: template.category === "endpoint_alert" ? "ENDPOINT" : template.category === "correlated_incident" ? "INCIDENT" : "IP",
      ip_address: template.ip,
      city: template.city,
      region: template.city,
      country: template.country,
      country_code: template.country_code,
      latitude: template.lat,
      longitude: template.lon,
      dest_latitude: template.dest_lat,
      dest_longitude: template.dest_lon,
      dest_label: template.dest_label,
      isp: "Synthetic Demo Carrier",
      asn: `AS64${500 + (simIndex % 99)}`,
      organization: "DEMO SIMULATION NETWORK",
      is_vpn_or_proxy: template.category === "ip_intel",
      is_hosting: true,
      geo_precision: "DEMO_SYNTHETIC",
      geo_note: "Triggered synthetic demo event for testing real-time 3D globe animations.",
      severity: template.severity,
      risk_score: template.score,
      confidence_level: 0.85,
      status: "ACTIVE",
      detection_source: "Demo Stream Simulator (DEMO)",
      title: template.title,
      summary: `Synthetic demonstration event arriving at ${template.city}, ${template.country} targeting ${template.dest_label}.`,
      related_endpoint_id: template.category === "endpoint_alert" || template.category === "correlated_incident" ? "DEMO-EP-001" : null,
      related_incident_id: template.category === "correlated_incident" ? `DEMO-INC-${crypto.randomBytes(2).toString("hex").toUpperCase()}` : null,
      correlation_status: template.category === "correlated_incident" ? "POSSIBLE_ASSOCIATION" : "STANDALONE",
      correlated_evidence:
        template.category === "correlated_incident"
          ? [
              { channel: "IP Intelligence", source_id: template.ip, summary: "Flagged demo proxy indicator", confidence: 0.83, relation_type: "POSSIBLE_ASSOCIATION" },
              { channel: "Endpoint Security", source_id: "DEMO-EP-001", summary: "Correlated outbound telemetry alert (DEMO)", confidence: 0.79, relation_type: "POSSIBLE_ASSOCIATION" },
            ]
          : [],
      recommended_action: CATEGORY_ACTIONS[template.category],
      module_route: CATEGORY_ROUTES[template.category],
      created_at: nowIso,
    };

    demoEvents.unshift(ev);
    if (demoEvents.length > 100) demoEvents.length = 100;
    lastDemoUpdateAt = nowIso;
    broadcastEvent(ev, "DEMO");
    hooks.addAudit?.("GLOBE_DEMO_EVENT", ev.event_id, `${ev.title} (${ev.city}, ${ev.country})`, hooks.getCurrentUser?.(req)?.username ?? "demo");

    res.status(201).json(ev);
  });

  return { router, onPlatformThreatEvent };
}
