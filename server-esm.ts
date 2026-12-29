import crypto from "node:crypto";
import express, { type Request, type Response } from "express";
import { GoogleGenAI } from "@google/genai";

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
  telemetry_counters: {
    suspicious_auth_events: number | null;
    malware_indicators: number | null;
    unusual_network_connections: number | null;
    config_weaknesses: number | null;
  };
  connected_domains: string[];
  connected_ips: string[];
  notes?: string;
}

export interface EsmSecurityEvent {
  event_id: string;
  endpoint_id: string;
  data_mode: "LIVE" | "DEMO";
  category:
    | "SUSPICIOUS_APP"
    | "CONFIG_CHANGE"
    | "UNUSUAL_LOGIN"
    | "MALWARE_INDICATOR"
    | "MALICIOUS_DOMAIN"
    | "SERVICE_FAILURE"
    | "UNAUTHORIZED_SOFTWARE"
    | "AGENT_HEARTBEAT"
    | "COMPLIANCE_DRIFT";
  timestamp: string;
  severity: EsmSeverity;
  title: string;
  explanation: string;
  recommended_action: string;
  indicator?: string | null;
  source: string;
  acknowledged: boolean;
  raw_metadata?: Record<string, unknown>;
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
  indicator_type: "DOMAIN" | "URL" | "IP" | "PHONE" | "FILE_HASH";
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
  event_type:
    | "ENDPOINT_REGISTERED"
    | "LOGIN_EVENT"
    | "SECURITY_ALERT"
    | "SOFTWARE_CHANGE"
    | "VULNERABILITY_DETECTED"
    | "INCIDENT_CREATED"
    | "ADMIN_ACTION"
    | "CORRELATION_MATCH"
    | "PATCH_AUTHORIZATION";
  severity: EsmSeverity;
  title: string;
  description: string;
  actor: string;
  timestamp: string;
  metadata?: Record<string, unknown>;
}

export interface EsmHooks {
  publishGlobalEvent: (event: {
    event_type: string;
    data_state: "LIVE" | "HISTORICAL" | "TEST";
    source: string;
    ip_address?: string | null;
    threat_classification: string;
    risk_score: number;
    severity: EsmSeverity;
    confidence_level: number;
    summary: string;
  }) => void;
  addAudit: (action: string, resource: string, details: string, actor?: string) => void;
  addNotification: (severity: string, title: string, message: string, source: string, riskScore: number) => void;
  getCrossChannelContext: () => {
    emailDomains: string[];
    flaggedUrls: string[];
    flaggedIps: string[];
    flaggedSmsSenders: string[];
    flaggedCallers: string[];
    totalCyberKillIncidents: number;
  };
  getCurrentUser?: (req: Request) => { username: string; email: string } | null;
}

// ---------------------------------------------------------------------------
// Documented Deterministic Risk Scoring Engine (0–100)
// ---------------------------------------------------------------------------

export function riskCategoryFromScore(score: number): RiskCategory {
  if (score >= 75) return "Critical";
  if (score >= 50) return "High";
  if (score >= 25) return "Moderate";
  return "Low";
}

export function evaluateEndpointRisk(
  ep: EndpointRecord,
  endpointVulns: EsmVulnerability[],
  endpointEvents: EsmSecurityEvent[],
): RiskAssessment {
  const breakdown: RiskFactorBreakdown[] = [];
  const reasons: string[] = [];
  const unavailableEvidence: string[] = [];
  const recommendations: string[] = [];

  // 1. Missing security updates (0–20)
  const missingUpdates = ep.compliance.missing_updates_count;
  if (missingUpdates === null) {
    breakdown.push({ factor: "Missing Security Updates", weight: 20, points: 0, available: false, detail: "Patch telemetry not yet reported by endpoint agent" });
    unavailableEvidence.push("Missing OS/security update count unavailable from agent");
  } else {
    const pts = Math.min(20, missingUpdates * 4);
    breakdown.push({ factor: "Missing Security Updates", weight: 20, points: pts, available: true, detail: `${missingUpdates} pending update(s)` });
    if (missingUpdates > 0) {
      reasons.push(`${missingUpdates} missing security update(s) increase exposure window`);
      recommendations.push(`Review and authorize installation of ${missingUpdates} pending security update(s)`);
    }
  }

  // 2. Known software vulnerabilities / CVSS (0–25)
  const openVulns = endpointVulns.filter((v) => v.patch_status === "OPEN" || v.patch_status === "PENDING_APPROVAL");
  if (!ep.inventory_authorized) {
    breakdown.push({ factor: "Known Vulnerabilities (CVE/CVSS)", weight: 25, points: 0, available: false, detail: "Software inventory inspection not authorized" });
    unavailableEvidence.push("Installed software inventory requires explicit authorization to map CVEs");
  } else if (openVulns.length === 0) {
    breakdown.push({ factor: "Known Vulnerabilities (CVE/CVSS)", weight: 25, points: 0, available: true, detail: "No open CVEs mapped to authorized inventory" });
  } else {
    const maxCvss = Math.max(...openVulns.map((v) => v.cvss_score ?? 5));
    const critCount = openVulns.filter((v) => (v.cvss_score ?? 0) >= 9).length;
    const pts = Math.min(25, Math.round(maxCvss * 2 + critCount * 4));
    breakdown.push({
      factor: "Known Vulnerabilities (CVE/CVSS)",
      weight: 25,
      points: pts,
      available: true,
      detail: `${openVulns.length} open CVE(s); highest CVSS ${maxCvss.toFixed(1)}`,
    });
    reasons.push(`${openVulns.length} open vulnerability record(s) (max CVSS ${maxCvss.toFixed(1)})`);
    recommendations.push(`Prioritize patching ${openVulns.map((v) => v.cve_id).slice(0, 3).join(", ")} with admin approval`);
  }

  // 3. Suspicious authentication events (0–15)
  const authCount = ep.telemetry_counters.suspicious_auth_events;
  const authEvents = endpointEvents.filter((e) => e.category === "UNUSUAL_LOGIN").length;
  if (authCount === null && authEvents === 0) {
    breakdown.push({ factor: "Suspicious Authentication Events", weight: 15, points: 0, available: false, detail: "Authentication event stream unavailable" });
    unavailableEvidence.push("Endpoint authentication logs not connected");
  } else {
    const total = (authCount ?? 0) + authEvents;
    const pts = Math.min(15, total * 5);
    breakdown.push({ factor: "Suspicious Authentication Events", weight: 15, points: pts, available: true, detail: `${total} anomalous auth event(s)` });
    if (total > 0) {
      reasons.push(`${total} suspicious authentication event(s) observed`);
      recommendations.push("Enforce MFA reset and review recent sign-in locations for the device owner");
    }
  }

  // 4. Detected malware indicators (0–20)
  const malwareCount = ep.telemetry_counters.malware_indicators;
  const malwareEvents = endpointEvents.filter((e) => e.category === "MALWARE_INDICATOR").length;
  if (malwareCount === null && malwareEvents === 0) {
    breakdown.push({ factor: "Malware Indicators", weight: 20, points: 0, available: false, detail: "Antimalware telemetry not yet reported" });
    unavailableEvidence.push("File-integrity and malware indicator feed unavailable");
  } else {
    const total = (malwareCount ?? 0) + malwareEvents;
    const pts = Math.min(20, total * 10);
    breakdown.push({ factor: "Malware Indicators", weight: 20, points: pts, available: true, detail: `${total} indicator(s) recorded` });
    if (total > 0) {
      reasons.push(`${total} malware indicator(s) flagged on endpoint`);
      recommendations.push("Verify file hashes against threat intelligence and consider controlled isolation if active");
    }
  }

  // 5. Unusual network connections (0–10)
  const netCount = ep.telemetry_counters.unusual_network_connections;
  const netEvents = endpointEvents.filter((e) => e.category === "MALICIOUS_DOMAIN").length;
  if (netCount === null && netEvents === 0) {
    breakdown.push({ factor: "Unusual Network Connections", weight: 10, points: 0, available: false, detail: "Network telemetry not connected" });
    unavailableEvidence.push("Outbound network flow telemetry unavailable");
  } else {
    const total = (netCount ?? 0) + netEvents;
    const pts = Math.min(10, total * 4);
    breakdown.push({ factor: "Unusual Network Connections", weight: 10, points: pts, available: true, detail: `${total} suspicious connection(s)` });
    if (total > 0) {
      reasons.push(`${total} unusual or flagged outbound network connection(s)`);
      recommendations.push("Cross-check flagged domains/IPs with CyberKill Email, URL, and IP Intelligence");
    }
  }

  // 6. Security configuration weaknesses (0–5)
  const weaknesses = ep.telemetry_counters.config_weaknesses;
  if (weaknesses === null) {
    breakdown.push({ factor: "Configuration Weaknesses", weight: 5, points: 0, available: false, detail: "Config posture scan unavailable" });
    unavailableEvidence.push("Security configuration benchmark not reported");
  } else {
    const pts = Math.min(5, weaknesses * 2);
    breakdown.push({ factor: "Configuration Weaknesses", weight: 5, points: pts, available: true, detail: `${weaknesses} configuration weakness(es)` });
    if (weaknesses > 0) {
      reasons.push(`${weaknesses} security configuration weakness(es) detected`);
      recommendations.push("Apply hardened baseline policy for firewall, remote access, and local privileges");
    }
  }

  // 7. Endpoint compliance status (0–5)
  const compPoints = ep.compliance.compliant ? 0 : Math.min(5, Math.max(2, ep.compliance.policy_violations.length));
  breakdown.push({
    factor: "Compliance Posture",
    weight: 5,
    points: compPoints,
    available: true,
    detail: ep.compliance.compliant ? "Compliant with active baseline" : `${ep.compliance.policy_violations.length} policy violation(s)`,
  });
  if (!ep.compliance.compliant) {
    reasons.push(`Non-compliant with ${ep.compliance.policy_violations.length} security policy control(s)`);
    recommendations.push("Remediate policy violations listed in Compliance Center");
  }

  const score = Math.min(100, Math.max(0, breakdown.reduce((sum, b) => sum + b.points, 0)));
  const category = riskCategoryFromScore(score);

  if (reasons.length === 0) {
    reasons.push("No active risk indicators found in available telemetry");
  }
  if (recommendations.length === 0) {
    recommendations.push("Maintain continuous agent monitoring and periodic compliance verification");
  }

  return {
    endpoint_id: ep.device_id,
    score,
    category,
    reasons,
    unavailable_evidence: unavailableEvidence,
    recommendations,
    breakdown,
    assessed_at: new Date().toISOString(),
  };
}

function computeCompliance(c: Omit<EndpointCompliance, "policy_violations" | "compliant" | "compliance_score" | "last_checked_at">): EndpointCompliance {
  const violations: string[] = [];
  let checks = 0;
  let passed = 0;

  if (c.firewall_enabled !== null) {
    checks++;
    if (c.firewall_enabled) passed++;
    else violations.push("Host firewall is disabled");
  }
  if (c.antivirus_enabled !== null) {
    checks++;
    if (c.antivirus_enabled) passed++;
    else violations.push("Antivirus / EDR real-time protection is disabled");
  }
  if (c.os_up_to_date !== null) {
    checks++;
    if (c.os_up_to_date) passed++;
    else violations.push("Operating system security updates are overdue");
  }
  if (c.disk_encryption_enabled !== null) {
    checks++;
    if (c.disk_encryption_enabled) passed++;
    else violations.push("Full-disk encryption is not enabled");
  }
  if (c.screen_lock_enabled !== null) {
    checks++;
    if (c.screen_lock_enabled) passed++;
    else violations.push("Automatic screen lock policy is not enforced");
  }

  const compliance_score = checks > 0 ? Math.round((passed / checks) * 100) : 0;
  return {
    ...c,
    policy_violations: violations,
    compliant: checks > 0 && violations.length === 0,
    compliance_score,
    last_checked_at: new Date().toISOString(),
  };
}

function deriveStatus(ep: EndpointRecord): EndpointStatus {
  if (!ep.agent_connected) return "Offline";
  if (ep.isolated || ep.risk_score >= 75) return "Critical";
  if (ep.risk_score >= 50) return "Warning";
  if (ep.risk_score >= 25) return "Monitoring";
  return "Protected";
}

function safeId(prefix: string) {
  return `${prefix}-${crypto.randomBytes(4).toString("hex").toUpperCase()}`;
}

function hashToken(token: string) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function isoMinutesAgo(mins: number) {
  return new Date(Date.now() - mins * 60_000).toISOString();
}

// ---------------------------------------------------------------------------
// Simple In-Memory Rate Limiter for Agent & AI Routes
// ---------------------------------------------------------------------------

function createRateLimiter(maxRequests: number, windowMs: number) {
  const buckets = new Map<string, { count: number; resetAt: number }>();
  return (req: Request, res: Response, next: () => void) => {
    const key = `${req.ip || "local"}:${req.path}`;
    const now = Date.now();
    const b = buckets.get(key);
    if (!b || b.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (b.count >= maxRequests) {
      res.status(429).json({ detail: "Rate limit exceeded. Please wait before retrying." });
      return;
    }
    b.count++;
    next();
  };
}

// ---------------------------------------------------------------------------
// ESM Router Factory
// ---------------------------------------------------------------------------

export function createEsmRouter(hooks: EsmHooks) {
  const router = express.Router();

  // Separate stores for strict LIVE vs DEMO separation
  const endpoints = new Map<string, EndpointRecord>();
  const events: EsmSecurityEvent[] = [];
  const vulnerabilities = new Map<string, EsmVulnerability>();
  const incidents = new Map<string, EsmIncident>();
  const correlations = new Map<string, EsmCorrelationRecord>();
  const timeline: EsmTimelineEntry[] = [];

  // Agent enrollment tokens (hashed) and issued agent bearer tokens (hashed)
  const enrollmentTokens = new Map<string, { device_name: string; os: EndpointOs; owner: string; department: string; expiresAt: number; used: boolean }>();
  const agentTokenHashes = new Map<string, string>(); // tokenHash -> device_id

  // SSE clients dedicated to ESM live stream
  const esmSseClients = new Set<Response>();

  const emitEsmEvent = (ev: EsmSecurityEvent) => {
    events.unshift(ev);
    if (events.length > 500) events.length = 500;
    const payload = `event: esm_event\ndata: ${JSON.stringify(ev)}\n\n`;
    for (const client of esmSseClients) {
      try {
        client.write(payload);
      } catch {
        esmSseClients.delete(client);
      }
    }
    if (ev.data_mode === "LIVE" && (ev.severity === "HIGH" || ev.severity === "CRITICAL")) {
      hooks.publishGlobalEvent({
        event_type: "endpoint_threat",
        data_state: "LIVE",
        source: "endpoint_security",
        threat_classification: ev.category,
        risk_score: ev.severity === "CRITICAL" ? 0.92 : 0.72,
        severity: ev.severity,
        confidence_level: 0.9,
        summary: `[${ev.endpoint_id}] ${ev.title}`,
      });
      hooks.addNotification(ev.severity, `Endpoint Alert (${ev.endpoint_id})`, ev.title, "endpoint_security", ev.severity === "CRITICAL" ? 0.92 : 0.72);
    }
  };

  const addTimeline = (entry: Omit<EsmTimelineEntry, "id">) => {
    const rec: EsmTimelineEntry = { id: safeId("TL"), ...entry };
    timeline.unshift(rec);
    if (timeline.length > 1000) timeline.length = 1000;
    return rec;
  };

  const recomputeEndpoint = (ep: EndpointRecord) => {
    const epVulns = Array.from(vulnerabilities.values()).filter(
      (v) => v.data_mode === ep.data_mode && v.affected_endpoints.includes(ep.device_id),
    );
    const epEvents = events.filter((e) => e.data_mode === ep.data_mode && e.endpoint_id === ep.device_id);
    const assessment = evaluateEndpointRisk(ep, epVulns, epEvents);
    ep.risk_score = assessment.score;
    ep.risk_category = assessment.category;
    ep.risk_reasons = assessment.reasons;
    ep.status = deriveStatus(ep);
    if (!ep.risk_history.length || ep.risk_history[ep.risk_history.length - 1].score !== assessment.score) {
      ep.risk_history.push({ timestamp: assessment.assessed_at, score: assessment.score, category: assessment.category });
      if (ep.risk_history.length > 24) ep.risk_history.shift();
    }
    return assessment;
  };

  // Seed clearly labeled DEMO records only (zero fake LIVE records)
  function seedDemoData() {
    const demoSpecs: Array<{
      id: string;
      name: string;
      os: EndpointOs;
      osVersion: string;
      ip: string;
      owner: string;
      dept: string;
      connected: boolean;
      lastMins: number;
      comp: [boolean | null, boolean | null, boolean | null, boolean | null, boolean | null, number | null];
      counters: EndpointRecord["telemetry_counters"];
      apps: InstalledApp[];
      domains: string[];
      ips: string[];
      isolated?: boolean;
      history: number[];
    }> = [
      {
        id: "DEMO-EP-001",
        name: "FIN-WKS-042",
        os: "Windows",
        osVersion: "Windows 11 Enterprise 23H2",
        ip: "10.24.8.42",
        owner: "A. Raman",
        dept: "Finance",
        connected: true,
        lastMins: 2,
        comp: [true, false, false, true, true, 4],
        counters: { suspicious_auth_events: 2, malware_indicators: 1, unusual_network_connections: 2, config_weaknesses: 2 },
        apps: [
          { name: "OpenSSL", version: "3.0.10", vendor: "OpenSSL", outdated: true, latest_version: "3.0.15" },
          { name: "Google Chrome", version: "126.0.6478", vendor: "Google", outdated: true, latest_version: "131.0.6778" },
          { name: "Microsoft Excel", version: "16.0.17830", vendor: "Microsoft" },
        ],
        domains: ["secure-verify-account.com", "hdfcbank-alerts.net"],
        ips: ["185.220.101.4", "45.133.1.22"],
        history: [34, 41, 56, 68, 84],
      },
      {
        id: "DEMO-EP-002",
        name: "PROD-API-LNX-01",
        os: "Linux",
        osVersion: "Ubuntu 22.04.4 LTS",
        ip: "10.10.2.15",
        owner: "S. Kulkarni",
        dept: "Platform Engineering",
        connected: true,
        lastMins: 1,
        comp: [true, true, false, true, true, 3],
        counters: { suspicious_auth_events: 1, malware_indicators: 0, unusual_network_connections: 1, config_weaknesses: 1 },
        apps: [
          { name: "OpenSSH", version: "9.3p1", vendor: "OpenBSD", outdated: true, latest_version: "9.8p1" },
          { name: "nginx", version: "1.24.0", vendor: "F5", outdated: true, latest_version: "1.26.2" },
          { name: "Docker Engine", version: "27.1.1", vendor: "Docker" },
        ],
        domains: ["api.internal.example"],
        ips: ["45.133.1.22"],
        history: [22, 31, 44, 52, 58],
      },
      {
        id: "DEMO-EP-003",
        name: "SOC-LAP-009",
        os: "Linux",
        osVersion: "Fedora 41 Workstation",
        ip: "10.24.4.19",
        owner: "J. Fernandes",
        dept: "Security Operations",
        connected: true,
        lastMins: 3,
        comp: [true, true, true, true, true, 0],
        counters: { suspicious_auth_events: 0, malware_indicators: 0, unusual_network_connections: 0, config_weaknesses: 0 },
        apps: [
          { name: "Wireshark", version: "4.4.1", vendor: "Wireshark Foundation" },
          { name: "Firefox", version: "133.0", vendor: "Mozilla" },
        ],
        domains: ["services.nvd.nist.gov"],
        ips: ["142.250.190.46"],
        history: [8, 6, 4, 4, 0],
      },
      {
        id: "DEMO-EP-004",
        name: "EXEC-WIN-011",
        os: "Windows",
        osVersion: "Windows 11 Pro 23H2",
        ip: "10.24.1.11",
        owner: "M. Iyer",
        dept: "Executive",
        connected: true,
        lastMins: 5,
        comp: [true, true, true, false, true, 1],
        counters: { suspicious_auth_events: 1, malware_indicators: 0, unusual_network_connections: 0, config_weaknesses: 1 },
        apps: [
          { name: "Zoom Workplace", version: "6.0.11", vendor: "Zoom", outdated: true, latest_version: "6.2.6" },
          { name: "Microsoft Teams", version: "24295.605", vendor: "Microsoft" },
        ],
        domains: ["teams.microsoft.com"],
        ips: ["142.250.190.46"],
        history: [18, 22, 24, 28, 30],
      },
      {
        id: "DEMO-EP-005",
        name: "HR-WKS-018",
        os: "Windows",
        osVersion: "Windows 10 Enterprise 22H2",
        ip: "10.24.9.18",
        owner: "P. Nair",
        dept: "Human Resources",
        connected: false,
        lastMins: 460,
        comp: [true, true, false, false, false, 2],
        counters: { suspicious_auth_events: 0, malware_indicators: 0, unusual_network_connections: 0, config_weaknesses: 1 },
        apps: [
          { name: "Adobe Acrobat Reader", version: "23.008.20470", vendor: "Adobe", outdated: true, latest_version: "24.005.20320" },
        ],
        domains: [],
        ips: [],
        history: [20, 26, 32, 35, 39],
      },
      {
        id: "DEMO-EP-006",
        name: "DEV-UBU-077",
        os: "Linux",
        osVersion: "Ubuntu 24.04.1 LTS",
        ip: "10.10.6.77",
        owner: "R. Menon",
        dept: "Engineering",
        connected: true,
        lastMins: 4,
        comp: [true, true, true, true, true, 0],
        counters: { suspicious_auth_events: 0, malware_indicators: 0, unusual_network_connections: 0, config_weaknesses: 0 },
        apps: [
          { name: "Node.js", version: "22.11.0", vendor: "OpenJS" },
          { name: "Git", version: "2.45.2", vendor: "Git" },
        ],
        domains: ["registry.npmjs.org"],
        ips: [],
        history: [12, 10, 8, 6, 4],
      },
      {
        id: "DEMO-EP-007",
        name: "DB-STAGE-03",
        os: "Linux",
        osVersion: "Debian 12.6",
        ip: "10.10.3.103",
        owner: "K. Desai",
        dept: "Data Engineering",
        connected: true,
        lastMins: 2,
        comp: [false, true, false, true, true, 3],
        counters: { suspicious_auth_events: 1, malware_indicators: 0, unusual_network_connections: 1, config_weaknesses: 2 },
        apps: [
          { name: "PostgreSQL", version: "15.5", vendor: "PostgreSQL", outdated: true, latest_version: "15.10" },
          { name: "OpenSSL", version: "3.0.10", vendor: "OpenSSL", outdated: true, latest_version: "3.0.15" },
        ],
        domains: [],
        ips: [],
        history: [40, 48, 52, 57, 61],
      },
      {
        id: "DEMO-EP-008",
        name: "OPS-MBP-004",
        os: "macOS",
        osVersion: "macOS 15.1 (Planned Agent)",
        ip: "10.24.2.54",
        owner: "V. Rao",
        dept: "IT Operations",
        connected: true,
        lastMins: 6,
        comp: [true, true, true, true, true, 0],
        counters: { suspicious_auth_events: 0, malware_indicators: 0, unusual_network_connections: 0, config_weaknesses: 0 },
        apps: [
          { name: "Slack", version: "4.41.97", vendor: "Salesforce" },
        ],
        domains: [],
        ips: [],
        history: [5, 5, 4, 4, 2],
      },
    ];

    for (const s of demoSpecs) {
      const comp = computeCompliance({
        firewall_enabled: s.comp[0],
        antivirus_enabled: s.comp[1],
        os_up_to_date: s.comp[2],
        disk_encryption_enabled: s.comp[3],
        screen_lock_enabled: s.comp[4],
        missing_updates_count: s.comp[5],
      });
      const ep: EndpointRecord = {
        device_id: s.id,
        device_name: s.name,
        os: s.os,
        os_version: s.osVersion,
        ip_address: s.ip,
        owner: s.owner,
        department: s.dept,
        data_mode: "DEMO",
        status: "Monitoring",
        agent_connected: s.connected,
        agent_version: s.os === "macOS" ? "0.9.0-preview" : "1.4.2",
        last_active_at: isoMinutesAgo(s.lastMins),
        last_snapshot_at: isoMinutesAgo(s.lastMins),
        registered_at: isoMinutesAgo(60 * 24 * 14),
        isolated: Boolean(s.isolated),
        inventory_authorized: true,
        installed_apps: s.apps,
        compliance: comp,
        risk_score: 0,
        risk_category: "Low",
        risk_reasons: [],
        risk_history: s.history.map((score, idx) => ({
          timestamp: isoMinutesAgo((s.history.length - idx) * 180),
          score,
          category: riskCategoryFromScore(score),
        })),
        telemetry_counters: s.counters,
        connected_domains: s.domains,
        connected_ips: s.ips,
      };
      endpoints.set(ep.device_id, ep);
      addTimeline({
        data_mode: "DEMO",
        endpoint_id: ep.device_id,
        event_type: "ENDPOINT_REGISTERED",
        severity: "LOW",
        title: `Registered ${ep.device_name} (${ep.os})`,
        description: `Demo endpoint enrolled under ${ep.owner} (${ep.department})`,
        actor: "demo-seed",
        timestamp: ep.registered_at,
      });
    }

    const demoVulns: EsmVulnerability[] = [
      {
        id: "DEMO-VULN-001",
        cve_id: "CVE-2024-6387",
        data_mode: "DEMO",
        application: "OpenSSH",
        installed_version: "9.3p1",
        fixed_version: "9.8p1",
        cvss_score: 8.1,
        cvss_severity: "HIGH",
        affected_endpoints: ["DEMO-EP-002"],
        summary: "Signal handler race condition in OpenSSH server (regreSSHion) on glibc-based Linux systems.",
        recommended_update: "Upgrade OpenSSH server package to 9.8p1 or apply vendor backported security patch.",
        patch_status: "OPEN",
        authorized_by: null,
        authorized_at: null,
        source: "NIST NVD (Demo Catalog Reference)",
        detected_at: isoMinutesAgo(320),
      },
      {
        id: "DEMO-VULN-002",
        cve_id: "CVE-2024-5535",
        data_mode: "DEMO",
        application: "OpenSSL",
        installed_version: "3.0.10",
        fixed_version: "3.0.15",
        cvss_score: 9.1,
        cvss_severity: "CRITICAL",
        affected_endpoints: ["DEMO-EP-001", "DEMO-EP-007"],
        summary: "Buffer overread risk in OpenSSL SSL_select_next_proto when handling malformed TLS extensions.",
        recommended_update: "Upgrade OpenSSL library to 3.0.15+ across affected hosts after change approval.",
        patch_status: "PENDING_APPROVAL",
        authorized_by: null,
        authorized_at: null,
        source: "NIST NVD (Demo Catalog Reference)",
        detected_at: isoMinutesAgo(210),
      },
      {
        id: "DEMO-VULN-003",
        cve_id: "CVE-2024-7971",
        data_mode: "DEMO",
        application: "Google Chrome",
        installed_version: "126.0.6478",
        fixed_version: "131.0.6778",
        cvss_score: 8.8,
        cvss_severity: "HIGH",
        affected_endpoints: ["DEMO-EP-001"],
        summary: "Type confusion in V8 JavaScript engine potentially allowing arbitrary code execution.",
        recommended_update: "Update Google Chrome to version 131.0.6778 or newer.",
        patch_status: "OPEN",
        authorized_by: null,
        authorized_at: null,
        source: "NIST NVD (Demo Catalog Reference)",
        detected_at: isoMinutesAgo(150),
      },
      {
        id: "DEMO-VULN-004",
        cve_id: "CVE-2024-41869",
        data_mode: "DEMO",
        application: "Adobe Acrobat Reader",
        installed_version: "23.008.20470",
        fixed_version: "24.005.20320",
        cvss_score: 7.8,
        cvss_severity: "HIGH",
        affected_endpoints: ["DEMO-EP-005"],
        summary: "Use-after-free vulnerability in PDF parsing could allow code execution via crafted document.",
        recommended_update: "Authorize Adobe Acrobat Reader update to 24.005.20320.",
        patch_status: "OPEN",
        authorized_by: null,
        authorized_at: null,
        source: "NIST NVD (Demo Catalog Reference)",
        detected_at: isoMinutesAgo(480),
      },
    ];
    for (const v of demoVulns) vulnerabilities.set(v.id, v);

    const demoEvents: EsmSecurityEvent[] = [
      {
        event_id: "DEMO-EVT-1001",
        endpoint_id: "DEMO-EP-001",
        data_mode: "DEMO",
        category: "MALICIOUS_DOMAIN",
        timestamp: isoMinutesAgo(18),
        severity: "CRITICAL",
        title: "Outbound DNS & HTTPS connection to phishing domain secure-verify-account.com",
        explanation: "Authorized network telemetry recorded an outbound connection matching a domain previously flagged in CyberKill Email Intelligence.",
        recommended_action: "Correlate with Email Intelligence, inspect browser history, and verify credentials on FIN-WKS-042.",
        indicator: "secure-verify-account.com",
        source: "demo-agent-telemetry",
        acknowledged: false,
      },
      {
        event_id: "DEMO-EVT-1002",
        endpoint_id: "DEMO-EP-001",
        data_mode: "DEMO",
        category: "MALWARE_INDICATOR",
        timestamp: isoMinutesAgo(16),
        severity: "CRITICAL",
        title: "Unsigned loader dropped in AppData\\Local\\Temp",
        explanation: "Simulated file-integrity rule matched an unsigned executable attempting scheduled task persistence.",
        recommended_action: "Confirm authorization with finance user and consider isolating FIN-WKS-042 for triage.",
        indicator: "update-kyc-helper.exe",
        source: "demo-agent-telemetry",
        acknowledged: false,
      },
      {
        event_id: "DEMO-EVT-1003",
        endpoint_id: "DEMO-EP-001",
        data_mode: "DEMO",
        category: "SERVICE_FAILURE",
        timestamp: isoMinutesAgo(24),
        severity: "HIGH",
        title: "Real-time antivirus protection disabled",
        explanation: "Windows Defender real-time monitoring transitioned from ON to OFF.",
        recommended_action: "Re-enable endpoint antivirus protection and audit administrative privilege usage.",
        source: "demo-agent-telemetry",
        acknowledged: false,
      },
      {
        event_id: "DEMO-EVT-1004",
        endpoint_id: "DEMO-EP-002",
        data_mode: "DEMO",
        category: "UNUSUAL_LOGIN",
        timestamp: isoMinutesAgo(35),
        severity: "HIGH",
        title: "SSH authentication attempt from known VPN/hosting IP 45.133.1.22",
        explanation: "Source IP matches anonymizing datacenter infrastructure flagged in CyberKill IP Intelligence.",
        recommended_action: "Enforce SSH key-only auth, rotate credentials, and block unauthorized IP ranges.",
        indicator: "45.133.1.22",
        source: "demo-agent-telemetry",
        acknowledged: false,
      },
      {
        event_id: "DEMO-EVT-1005",
        endpoint_id: "DEMO-EP-007",
        data_mode: "DEMO",
        category: "CONFIG_CHANGE",
        timestamp: isoMinutesAgo(62),
        severity: "MEDIUM",
        title: "Local firewall rule table flushed on DB-STAGE-03",
        explanation: "ufw firewall transitioned to inactive state during staging maintenance window.",
        recommended_action: "Restore approved firewall baseline or document approved maintenance exception.",
        source: "demo-agent-telemetry",
        acknowledged: true,
      },
      {
        event_id: "DEMO-EVT-1006",
        endpoint_id: "DEMO-EP-004",
        data_mode: "DEMO",
        category: "UNAUTHORIZED_SOFTWARE",
        timestamp: isoMinutesAgo(110),
        severity: "MEDIUM",
        title: "Unapproved remote-support utility detected",
        explanation: "Software inventory check observed an unapproved remote-access installer outside standard catalog.",
        recommended_action: "Verify with executive owner and remove if unauthorized.",
        source: "demo-agent-telemetry",
        acknowledged: false,
      },
    ];
    events.push(...demoEvents);

    for (const ev of demoEvents) {
      addTimeline({
        data_mode: "DEMO",
        endpoint_id: ev.endpoint_id,
        event_type: "SECURITY_ALERT",
        severity: ev.severity,
        title: ev.title,
        description: ev.explanation,
        actor: ev.source,
        timestamp: ev.timestamp,
      });
    }

    const demoInc: EsmIncident = {
      incident_id: "DEMO-INC-201",
      data_mode: "DEMO",
      title: "Correlated Phishing URL & Unsigned Loader on FIN-WKS-042",
      severity: "CRITICAL",
      status: "INVESTIGATING",
      affected_endpoints: ["DEMO-EP-001"],
      correlated_event_ids: ["DEMO-EVT-1001", "DEMO-EVT-1002", "DEMO-EVT-1003"],
      correlated_channels: ["Email Intelligence", "Website Intelligence", "Endpoint Security"],
      summary:
        "Email phishing lure linked to secure-verify-account.com correlates temporally with outbound DNS/HTTPS connection, antivirus deactivation, and unsigned loader drop on FIN-WKS-042 (DEMO data).",
      recommended_containment: [
        "Verify with finance analyst A. Raman whether email attachment or link was opened.",
        "Confirm administrator authorization before isolating FIN-WKS-042 from corporate VLAN.",
        "Collect forensic artifact hashes and revoke active SSO sessions.",
      ],
      actions: [
        {
          id: "ACT-001",
          action: "AUTO_CORRELATION_CREATED",
          actor: "cyberkill-correlation-engine",
          note: "Linked 3 endpoint telemetry events with CyberKill Email/URL indicator.",
          executed: true,
          timestamp: isoMinutesAgo(15),
        },
      ],
      created_at: isoMinutesAgo(15),
      updated_at: isoMinutesAgo(12),
      confidence: 0.88,
    };
    incidents.set(demoInc.incident_id, demoInc);

    const demoCorr: EsmCorrelationRecord = {
      correlation_id: "DEMO-CORR-01",
      data_mode: "DEMO",
      title: "Phishing Domain Matches Outbound Endpoint Traffic",
      indicator_type: "DOMAIN",
      indicator_value: "secure-verify-account.com",
      channels: [
        { channel: "Email Intelligence", source_id: "MAIL-DEMO-88", summary: "Sender security@hdfcbank-alerts.net included credential-harvest link", timestamp: isoMinutesAgo(28) },
        { channel: "Endpoint Security", source_id: "DEMO-EVT-1001", summary: "FIN-WKS-042 connected to secure-verify-account.com over port 443", timestamp: isoMinutesAgo(18) },
      ],
      affected_endpoints: ["DEMO-EP-001"],
      confidence: 0.88,
      risk_level: "Critical",
      ai_assessment: "Strong temporal alignment between phishing email link and endpoint outbound connection. Combined with disabled AV and temp binary drop, immediate analyst verification is warranted.",
      caveat: "Related indicators increase suspicion but do not automatically prove compromise without forensic verification.",
      linked_incident_id: "DEMO-INC-201",
      created_at: isoMinutesAgo(15),
    };
    correlations.set(demoCorr.correlation_id, demoCorr);

    const demoCorrIp: EsmCorrelationRecord = {
      correlation_id: "DEMO-CORR-02",
      data_mode: "DEMO",
      title: "Flagged Hosting IP Observed in SSH Authentication Log",
      indicator_type: "IP",
      indicator_value: "45.133.1.22",
      channels: [
        { channel: "IP Intelligence", source_id: "IP-DEMO-45", summary: "AS49981 Bulletproof Hosting Ltd flagged for VPN/Proxy activity", timestamp: isoMinutesAgo(90) },
        { channel: "Endpoint Security", source_id: "DEMO-EVT-1004", summary: "PROD-API-LNX-01 logged SSH auth attempt from 45.133.1.22", timestamp: isoMinutesAgo(35) },
      ],
      affected_endpoints: ["DEMO-EP-002"],
      confidence: 0.74,
      risk_level: "High",
      ai_assessment: "External hosting IP matches prior IP reputation alerts. Confirm whether SSH attempt succeeded or was blocked by key policy.",
      caveat: "External scan traffic alone does not confirm unauthorized access.",
      linked_incident_id: null,
      created_at: isoMinutesAgo(32),
    };
    correlations.set(demoCorrIp.correlation_id, demoCorrIp);

    addTimeline({
      data_mode: "DEMO",
      endpoint_id: "DEMO-EP-001",
      event_type: "CORRELATION_MATCH",
      severity: "CRITICAL",
      title: "Cross-channel correlation linked Email link to FIN-WKS-042",
      description: demoCorr.ai_assessment,
      actor: "cyberkill-correlation-engine",
      timestamp: isoMinutesAgo(15),
    });

    for (const ep of endpoints.values()) {
      recomputeEndpoint(ep);
    }
  }

  seedDemoData();

  function parseMode(raw: unknown): EsmDataMode {
    const val = String(raw ?? "DEMO").toUpperCase();
    if (val === "LIVE" || val === "OFFLINE" || val === "DEMO") return val;
    return "DEMO";
  }

  function endpointsForMode(mode: EsmDataMode): EndpointRecord[] {
    const all = Array.from(endpoints.values());
    if (mode === "LIVE") return all.filter((e) => e.data_mode === "LIVE");
    if (mode === "OFFLINE") return all.filter((e) => e.data_mode === "LIVE" || e.data_mode === "DEMO");
    return all.filter((e) => e.data_mode === "DEMO");
  }

  // -------------------------------------------------------------------------
  // Real-time SSE Stream
  // -------------------------------------------------------------------------

  router.get("/events/stream", (req, res) => {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();
    res.write(`event: connected\ndata: ${JSON.stringify({ status: "connected", live_endpoints: Array.from(endpoints.values()).filter((e) => e.data_mode === "LIVE").length })}\n\n`);
    esmSseClients.add(res);
    const keepAlive = setInterval(() => {
      try {
        res.write(": keepalive\n\n");
      } catch {
        clearInterval(keepAlive);
        esmSseClients.delete(res);
      }
    }, 25000);
    req.on("close", () => {
      clearInterval(keepAlive);
      esmSseClients.delete(res);
    });
  });

  // -------------------------------------------------------------------------
  // 1. Overview Dashboard
  // -------------------------------------------------------------------------

  router.get("/overview", (req, res) => {
    const mode = parseMode(req.query.mode);
    const list = endpointsForMode(mode);
    const modeEvents = mode === "OFFLINE" ? events : events.filter((e) => e.data_mode === mode);
    const modeVulns = Array.from(vulnerabilities.values()).filter((v) => mode === "OFFLINE" || v.data_mode === mode);
    const modeIncidents = Array.from(incidents.values()).filter((i) => mode === "OFFLINE" || i.data_mode === mode);

    const active = list.filter((e) => e.agent_connected).length;
    const attention = list.filter((e) => e.status === "Warning" || e.status === "Critical").length;
    const criticalIncidents = modeIncidents.filter((i) => i.severity === "CRITICAL" && i.status !== "RESOLVED").length;
    const vulnerableSet = new Set<string>();
    for (const v of modeVulns) {
      if (v.patch_status === "OPEN" || v.patch_status === "PENDING_APPROVAL") {
        for (const id of v.affected_endpoints) vulnerableSet.add(id);
      }
    }
    const compliancePct =
      list.length > 0 ? Math.round((list.filter((e) => e.compliance.compliant).length / list.length) * 100) : 0;

    const statusCounts: Record<EndpointStatus, number> = {
      Protected: 0,
      Monitoring: 0,
      Warning: 0,
      Critical: 0,
      Offline: 0,
    };
    const osCounts: Record<string, number> = { Windows: 0, Linux: 0, macOS: 0 };
    const riskCounts: Record<RiskCategory, number> = { Low: 0, Moderate: 0, High: 0, Critical: 0 };

    for (const ep of list) {
      statusCounts[ep.status]++;
      osCounts[ep.os] = (osCounts[ep.os] ?? 0) + 1;
      riskCounts[ep.risk_category]++;
    }

    const lastSnapshotAt = list
      .map((e) => e.last_snapshot_at)
      .sort()
      .reverse()[0] ?? null;

    res.json({
      mode,
      is_demo: mode === "DEMO",
      last_snapshot_at: lastSnapshotAt,
      metrics: {
        total_endpoints: list.length,
        active_endpoints: active,
        devices_requiring_attention: attention,
        critical_incidents: criticalIncidents,
        vulnerable_endpoints: vulnerableSet.size,
        compliance_percentage: compliancePct,
        realtime_event_count: modeEvents.length,
      },
      status_distribution: Object.entries(statusCounts).map(([name, value]) => ({ name, value })),
      os_distribution: Object.entries(osCounts).map(([name, value]) => ({ name, value })),
      risk_distribution: Object.entries(riskCounts).map(([name, value]) => ({ name, value })),
      recent_incidents: modeIncidents.slice(0, 6),
      recent_events: modeEvents.slice(0, 10),
      agent_connection: {
        live_registered: Array.from(endpoints.values()).filter((e) => e.data_mode === "LIVE").length,
        live_connected: Array.from(endpoints.values()).filter((e) => e.data_mode === "LIVE" && e.agent_connected).length,
        gemini_configured: Boolean(process.env.GEMINI_API_KEY),
        nvd_api_key_configured: Boolean(process.env.NVD_API_KEY),
      },
    });
  });

  // -------------------------------------------------------------------------
  // 2. Smart Endpoint Inventory
  // -------------------------------------------------------------------------

  router.get("/endpoints", (req, res) => {
    const mode = parseMode(req.query.mode);
    const search = String(req.query.search ?? "").toLowerCase().trim();
    const os = String(req.query.os ?? "ALL");
    const status = String(req.query.status ?? "ALL");
    const sortBy = String(req.query.sort ?? "risk_desc");

    let list = endpointsForMode(mode);
    if (search) {
      list = list.filter(
        (e) =>
          e.device_id.toLowerCase().includes(search) ||
          e.device_name.toLowerCase().includes(search) ||
          e.owner.toLowerCase().includes(search) ||
          e.ip_address.toLowerCase().includes(search) ||
          e.department.toLowerCase().includes(search),
      );
    }
    if (os !== "ALL") list = list.filter((e) => e.os === os);
    if (status !== "ALL") list = list.filter((e) => e.status === status);

    if (sortBy === "risk_desc") list = [...list].sort((a, b) => b.risk_score - a.risk_score);
    else if (sortBy === "risk_asc") list = [...list].sort((a, b) => a.risk_score - b.risk_score);
    else if (sortBy === "name") list = [...list].sort((a, b) => a.device_name.localeCompare(b.device_name));
    else list = [...list].sort((a, b) => b.last_active_at.localeCompare(a.last_active_at));

    res.json({ mode, endpoints: list, count: list.length });
  });

  router.get("/endpoints/:deviceId", (req, res) => {
    const ep = endpoints.get(req.params.deviceId);
    if (!ep) {
      res.status(404).json({ detail: "Endpoint not found" });
      return;
    }
    const epVulns = Array.from(vulnerabilities.values()).filter(
      (v) => v.data_mode === ep.data_mode && v.affected_endpoints.includes(ep.device_id),
    );
    const epEvents = events.filter((e) => e.data_mode === ep.data_mode && e.endpoint_id === ep.device_id);
    const epTimeline = timeline.filter((t) => t.endpoint_id === ep.device_id);
    const assessment = evaluateEndpointRisk(ep, epVulns, epEvents);
    res.json({ endpoint: ep, risk_assessment: assessment, vulnerabilities: epVulns, events: epEvents, history: epTimeline });
  });

  router.post("/endpoints", (req, res) => {
    const b = req.body ?? {};
    const deviceName = String(b.device_name ?? "").trim();
    const osRaw = String(b.os ?? "Windows");
    const os: EndpointOs = osRaw === "Linux" || osRaw === "macOS" ? osRaw : "Windows";
    const ipAddress = String(b.ip_address ?? "").trim();
    const owner = String(b.owner ?? "").trim();
    const department = String(b.department ?? "General").trim();
    const dataMode: "LIVE" | "DEMO" = String(b.data_mode ?? "LIVE").toUpperCase() === "DEMO" ? "DEMO" : "LIVE";
    const inventoryAuthorized = Boolean(b.inventory_authorized);

    if (!deviceName || !owner) {
      res.status(400).json({ detail: "device_name and owner are required." });
      return;
    }

    const deviceId = safeId(dataMode === "DEMO" ? "DEMO-EP" : "EP");
    const now = new Date().toISOString();
    const compliance = computeCompliance({
      firewall_enabled: typeof b.firewall_enabled === "boolean" ? b.firewall_enabled : null,
      antivirus_enabled: typeof b.antivirus_enabled === "boolean" ? b.antivirus_enabled : null,
      os_up_to_date: typeof b.os_up_to_date === "boolean" ? b.os_up_to_date : null,
      disk_encryption_enabled: typeof b.disk_encryption_enabled === "boolean" ? b.disk_encryption_enabled : null,
      screen_lock_enabled: typeof b.screen_lock_enabled === "boolean" ? b.screen_lock_enabled : null,
      missing_updates_count: typeof b.missing_updates_count === "number" ? b.missing_updates_count : null,
    });

    const ep: EndpointRecord = {
      device_id: deviceId,
      device_name: deviceName.slice(0, 80),
      os,
      os_version: String(b.os_version ?? `${os} (pending agent report)`).slice(0, 80),
      ip_address: ipAddress || "Pending agent report",
      owner: owner.slice(0, 80),
      department: department.slice(0, 80),
      data_mode: dataMode,
      status: "Offline",
      agent_connected: false,
      agent_version: null,
      last_active_at: now,
      last_snapshot_at: now,
      registered_at: now,
      isolated: false,
      inventory_authorized: inventoryAuthorized,
      installed_apps: [],
      compliance,
      risk_score: 0,
      risk_category: "Low",
      risk_reasons: [],
      risk_history: [],
      telemetry_counters: {
        suspicious_auth_events: null,
        malware_indicators: null,
        unusual_network_connections: null,
        config_weaknesses: null,
      },
      connected_domains: [],
      connected_ips: [],
    };
    endpoints.set(deviceId, ep);
    recomputeEndpoint(ep);

    // Issue one-time enrollment token for genuine agent connection
    const enrollToken = `ck_enroll_${crypto.randomBytes(18).toString("base64url")}`;
    enrollmentTokens.set(hashToken(enrollToken), {
      device_name: ep.device_name,
      os: ep.os,
      owner: ep.owner,
      department: ep.department,
      expiresAt: Date.now() + 24 * 3600_000,
      used: false,
    });

    const actor = hooks.getCurrentUser?.(req)?.username ?? "admin";
    addTimeline({
      data_mode: dataMode,
      endpoint_id: deviceId,
      event_type: "ENDPOINT_REGISTERED",
      severity: "LOW",
      title: `Registered endpoint ${ep.device_name}`,
      description: `Added to ${dataMode} inventory (${ep.os}, owner: ${ep.owner}). Awaiting authenticated agent heartbeat.`,
      actor,
      timestamp: now,
    });
    hooks.addAudit("ESM_ENDPOINT_REGISTER", deviceId, `${ep.device_name} (${dataMode})`, actor);

    res.status(201).json({
      endpoint: ep,
      enrollment_token: enrollToken,
      enrollment_expires_hours: 24,
      note: "Store this one-time enrollment token securely on the endpoint agent. It will not be shown again.",
    });
  });

  router.delete("/endpoints/:deviceId", (req, res) => {
    const ep = endpoints.get(req.params.deviceId);
    if (!ep) {
      res.status(404).json({ detail: "Endpoint not found" });
      return;
    }
    endpoints.delete(ep.device_id);
    const actor = hooks.getCurrentUser?.(req)?.username ?? "admin";
    hooks.addAudit("ESM_ENDPOINT_REMOVE", ep.device_id, `Removed ${ep.device_name} (${ep.data_mode})`, actor);
    addTimeline({
      data_mode: ep.data_mode,
      endpoint_id: ep.device_id,
      event_type: "ADMIN_ACTION",
      severity: "LOW",
      title: `Removed endpoint ${ep.device_name}`,
      description: "Endpoint registration revoked by administrator.",
      actor,
      timestamp: new Date().toISOString(),
    });
    res.json({ deleted: true, device_id: ep.device_id });
  });

  // -------------------------------------------------------------------------
  // Endpoint Agent Enrollment & Authenticated Telemetry Ingestion
  // -------------------------------------------------------------------------

  const agentLimiter = createRateLimiter(60, 60_000);

  router.post("/agent/enroll", agentLimiter, (req, res) => {
    const rawToken = String(req.body?.enrollment_token ?? "");
    const hashed = hashToken(rawToken);
    const slot = enrollmentTokens.get(hashed);
    if (!slot || slot.used || slot.expiresAt <= Date.now()) {
      res.status(401).json({ detail: "Invalid, used, or expired enrollment token." });
      return;
    }
    slot.used = true;

    const match = Array.from(endpoints.values()).find(
      (e) => e.device_name === slot.device_name && e.data_mode === "LIVE" && !e.agent_connected,
    );
    const deviceId = match ? match.device_id : safeId("EP");
    const agentToken = `ck_agent_${crypto.randomBytes(24).toString("base64url")}`;
    agentTokenHashes.set(hashToken(agentToken), deviceId);

    if (match) {
      match.agent_connected = true;
      match.agent_version = String(req.body?.agent_version ?? "1.0.0").slice(0, 32);
      match.last_active_at = new Date().toISOString();
      match.last_snapshot_at = match.last_active_at;
      recomputeEndpoint(match);
    }

    res.status(201).json({
      device_id: deviceId,
      agent_token: agentToken,
      heartbeat_url: "/api/v1/esm/agent/heartbeat",
      telemetry_url: "/api/v1/esm/agent/telemetry",
    });
  });

  function authenticateAgent(req: Request, res: Response): EndpointRecord | null {
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    const deviceId = token ? agentTokenHashes.get(hashToken(token)) : undefined;
    if (!deviceId) {
      res.status(401).json({ detail: "Valid agent bearer token required." });
      return null;
    }
    const ep = endpoints.get(deviceId);
    if (!ep) {
      res.status(404).json({ detail: "Registered endpoint not found." });
      return null;
    }
    return ep;
  }

  router.post("/agent/heartbeat", agentLimiter, (req, res) => {
    const ep = authenticateAgent(req, res);
    if (!ep) return;
    const now = new Date().toISOString();
    ep.agent_connected = true;
    ep.last_active_at = now;
    ep.last_snapshot_at = now;
    if (req.body?.ip_address) ep.ip_address = String(req.body.ip_address).slice(0, 64);
    if (req.body?.os_version) ep.os_version = String(req.body.os_version).slice(0, 80);
    if (req.body?.compliance) {
      const c = req.body.compliance;
      ep.compliance = computeCompliance({
        firewall_enabled: typeof c.firewall_enabled === "boolean" ? c.firewall_enabled : ep.compliance.firewall_enabled,
        antivirus_enabled: typeof c.antivirus_enabled === "boolean" ? c.antivirus_enabled : ep.compliance.antivirus_enabled,
        os_up_to_date: typeof c.os_up_to_date === "boolean" ? c.os_up_to_date : ep.compliance.os_up_to_date,
        disk_encryption_enabled: typeof c.disk_encryption_enabled === "boolean" ? c.disk_encryption_enabled : ep.compliance.disk_encryption_enabled,
        screen_lock_enabled: typeof c.screen_lock_enabled === "boolean" ? c.screen_lock_enabled : ep.compliance.screen_lock_enabled,
        missing_updates_count: typeof c.missing_updates_count === "number" ? c.missing_updates_count : ep.compliance.missing_updates_count,
      });
    }
    if (Array.isArray(req.body?.installed_apps) && ep.inventory_authorized) {
      ep.installed_apps = req.body.installed_apps.slice(0, 300).map((a: Record<string, unknown>) => ({
        name: String(a.name ?? "").slice(0, 100),
        version: String(a.version ?? "").slice(0, 40),
        vendor: String(a.vendor ?? "Unknown").slice(0, 80),
      }));
    }
    recomputeEndpoint(ep);
    res.json({ status: "ok", device_id: ep.device_id, isolated: ep.isolated, received_at: now });
  });

  router.post("/agent/telemetry", agentLimiter, (req, res) => {
    const ep = authenticateAgent(req, res);
    if (!ep) return;
    const b = req.body ?? {};
    const validCategories: EsmSecurityEvent["category"][] = [
      "SUSPICIOUS_APP",
      "CONFIG_CHANGE",
      "UNUSUAL_LOGIN",
      "MALWARE_INDICATOR",
      "MALICIOUS_DOMAIN",
      "SERVICE_FAILURE",
      "UNAUTHORIZED_SOFTWARE",
      "COMPLIANCE_DRIFT",
    ];
    const category = validCategories.includes(b.category) ? b.category : "SUSPICIOUS_APP";
    const severity: EsmSeverity = ["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(String(b.severity).toUpperCase())
      ? (String(b.severity).toUpperCase() as EsmSeverity)
      : "MEDIUM";
    const now = new Date().toISOString();

    const ev: EsmSecurityEvent = {
      event_id: safeId("EVT"),
      endpoint_id: ep.device_id,
      data_mode: "LIVE",
      category,
      timestamp: now,
      severity,
      title: String(b.title ?? "Endpoint security event").slice(0, 160),
      explanation: String(b.explanation ?? "Reported by authenticated endpoint agent.").slice(0, 600),
      recommended_action: String(b.recommended_action ?? "Investigate event in Incident Response.").slice(0, 300),
      indicator: b.indicator ? String(b.indicator).slice(0, 200) : null,
      source: `agent:${ep.device_id}`,
      acknowledged: false,
    };
    ep.last_active_at = now;
    ep.last_snapshot_at = now;
    if (category === "UNUSUAL_LOGIN") ep.telemetry_counters.suspicious_auth_events = (ep.telemetry_counters.suspicious_auth_events ?? 0) + 1;
    if (category === "MALWARE_INDICATOR") ep.telemetry_counters.malware_indicators = (ep.telemetry_counters.malware_indicators ?? 0) + 1;
    if (category === "MALICIOUS_DOMAIN") {
      ep.telemetry_counters.unusual_network_connections = (ep.telemetry_counters.unusual_network_connections ?? 0) + 1;
      if (ev.indicator) ep.connected_domains.push(ev.indicator);
    }

    emitEsmEvent(ev);
    addTimeline({
      data_mode: "LIVE",
      endpoint_id: ep.device_id,
      event_type: "SECURITY_ALERT",
      severity,
      title: ev.title,
      description: ev.explanation,
      actor: ev.source,
      timestamp: now,
    });
    recomputeEndpoint(ep);
    res.status(201).json(ev);
  });

  // -------------------------------------------------------------------------
  // 3. Risk Assessment
  // -------------------------------------------------------------------------

  router.get("/risk", (req, res) => {
    const mode = parseMode(req.query.mode);
    const list = endpointsForMode(mode);
    const assessments = list
      .map((ep) => {
        const epVulns = Array.from(vulnerabilities.values()).filter(
          (v) => v.data_mode === ep.data_mode && v.affected_endpoints.includes(ep.device_id),
        );
        const epEvents = events.filter((e) => e.data_mode === ep.data_mode && e.endpoint_id === ep.device_id);
        return {
          endpoint: {
            device_id: ep.device_id,
            device_name: ep.device_name,
            os: ep.os,
            owner: ep.owner,
            status: ep.status,
            data_mode: ep.data_mode,
            risk_history: ep.risk_history,
          },
          assessment: evaluateEndpointRisk(ep, epVulns, epEvents),
        };
      })
      .sort((a, b) => b.assessment.score - a.assessment.score);

    res.json({
      mode,
      scoring_model: {
        scale: "0-100",
        tiers: [
          { label: "Low", range: "0–24" },
          { label: "Moderate", range: "25–49" },
          { label: "High", range: "50–74" },
          { label: "Critical", range: "75–100" },
        ],
        weights: [
          { factor: "Missing Security Updates", max_points: 20 },
          { factor: "Known Vulnerabilities (CVE/CVSS)", max_points: 25 },
          { factor: "Suspicious Authentication Events", max_points: 15 },
          { factor: "Malware Indicators", max_points: 20 },
          { factor: "Unusual Network Connections", max_points: 10 },
          { factor: "Configuration Weaknesses", max_points: 5 },
          { factor: "Compliance Posture", max_points: 5 },
        ],
      },
      assessments,
    });
  });

  // -------------------------------------------------------------------------
  // 4. Threat Events & Monitoring
  // -------------------------------------------------------------------------

  router.get("/events", (req, res) => {
    const mode = parseMode(req.query.mode);
    const severity = String(req.query.severity ?? "ALL").toUpperCase();
    const category = String(req.query.category ?? "ALL").toUpperCase();
    const endpointId = String(req.query.endpoint_id ?? "ALL");

    let list = mode === "OFFLINE" ? events : events.filter((e) => e.data_mode === mode);
    if (severity !== "ALL") list = list.filter((e) => e.severity === severity);
    if (category !== "ALL") list = list.filter((e) => e.category === category);
    if (endpointId !== "ALL") list = list.filter((e) => e.endpoint_id === endpointId);

    res.json({ mode, events: list, count: list.length });
  });

  router.patch("/events/:eventId/acknowledge", (req, res) => {
    const ev = events.find((e) => e.event_id === req.params.eventId);
    if (!ev) {
      res.status(404).json({ detail: "Event not found" });
      return;
    }
    ev.acknowledged = true;
    const actor = hooks.getCurrentUser?.(req)?.username ?? "admin";
    hooks.addAudit("ESM_EVENT_ACK", ev.event_id, `Acknowledged ${ev.category} on ${ev.endpoint_id}`, actor);
    res.json(ev);
  });

  // Explicit clearly labeled DEMO event simulator (never touches LIVE store!)
  router.post("/demo/simulate-event", (req, res) => {
    const demoEndpoints = Array.from(endpoints.values()).filter((e) => e.data_mode === "DEMO");
    const targetId = String(req.body?.endpoint_id ?? demoEndpoints[0]?.device_id ?? "DEMO-EP-001");
    const target = endpoints.get(targetId);
    if (!target || target.data_mode !== "DEMO") {
      res.status(400).json({ detail: "Simulations are strictly restricted to DEMO endpoints." });
      return;
    }
    const category = String(req.body?.category ?? "MALICIOUS_DOMAIN") as EsmSecurityEvent["category"];
    const severity = String(req.body?.severity ?? "HIGH").toUpperCase() as EsmSeverity;
    const ev: EsmSecurityEvent = {
      event_id: safeId("DEMO-EVT"),
      endpoint_id: target.device_id,
      data_mode: "DEMO",
      category,
      timestamp: new Date().toISOString(),
      severity,
      title: String(req.body?.title ?? `[DEMO] Simulated ${category.replace(/_/g, " ").toLowerCase()} on ${target.device_name}`),
      explanation: String(req.body?.explanation ?? "Simulated demonstration event triggered by analyst — not real host telemetry."),
      recommended_action: "Review in DEMO mode only; never treat simulated events as real compromises.",
      indicator: req.body?.indicator ? String(req.body.indicator) : "secure-verify-account.com",
      source: "demo-simulator",
      acknowledged: false,
    };
    emitEsmEvent(ev);
    addTimeline({
      data_mode: "DEMO",
      endpoint_id: target.device_id,
      event_type: "SECURITY_ALERT",
      severity,
      title: ev.title,
      description: ev.explanation,
      actor: "demo-simulator",
      timestamp: ev.timestamp,
    });
    recomputeEndpoint(target);
    res.status(201).json(ev);
  });

  // -------------------------------------------------------------------------
  // 5. Vulnerability & Patch Management (with real NIST NVD API v2 lookup)
  // -------------------------------------------------------------------------

  router.get("/vulnerabilities", (req, res) => {
    const mode = parseMode(req.query.mode);
    const list = Array.from(vulnerabilities.values()).filter((v) => mode === "OFFLINE" || v.data_mode === mode);
    const total = list.length;
    const patched = list.filter((v) => v.patch_status === "PATCHED").length;
    const open = list.filter((v) => v.patch_status === "OPEN").length;
    const pending = list.filter((v) => v.patch_status === "PENDING_APPROVAL").length;
    res.json({
      mode,
      summary: { total, open, pending_approval: pending, patched, remediation_progress: total ? Math.round((patched / total) * 100) : 0 },
      vulnerabilities: list.sort((a, b) => (b.cvss_score ?? 0) - (a.cvss_score ?? 0)),
    });
  });

  router.get("/vulnerabilities/nvd-search", createRateLimiter(20, 60_000), async (req, res) => {
    const query = String(req.query.query ?? "").trim();
    if (!query || query.length < 2 || query.length > 80) {
      res.status(400).json({ detail: "Provide a valid software or CVE search query (2–80 characters)." });
      return;
    }
    const url = new URL("https://services.nvd.nist.gov/rest/json/cves/2.0");
    if (/^CVE-\d{4}-\d{4,}$/i.test(query)) {
      url.searchParams.set("cveId", query.toUpperCase());
    } else {
      url.searchParams.set("keywordSearch", query);
    }
    url.searchParams.set("resultsPerPage", "10");

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const headers: Record<string, string> = { Accept: "application/json" };
      if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;
      const upstream = await fetch(url.toString(), { headers, signal: controller.signal });
      if (!upstream.ok) {
        res.status(502).json({
          detail: `NIST NVD API returned HTTP ${upstream.status}. Try again shortly or configure NVD_API_KEY.`,
          source: "NIST NVD API v2",
        });
        return;
      }
      const data = (await upstream.json()) as {
        vulnerabilities?: Array<{
          cve: {
            id: string;
            descriptions?: Array<{ lang: string; value: string }>;
            published?: string;
            metrics?: {
              cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
              cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
            };
          };
        }>;
      };
      const items = (data.vulnerabilities ?? []).map((entry) => {
        const cve = entry.cve;
        const metric = cve.metrics?.cvssMetricV31?.[0]?.cvssData ?? cve.metrics?.cvssMetricV30?.[0]?.cvssData;
        const desc = cve.descriptions?.find((d) => d.lang === "en")?.value ?? "No description available.";
        return {
          cve_id: cve.id,
          cvss_score: metric?.baseScore ?? null,
          cvss_severity: (metric?.baseSeverity ?? "UNKNOWN") as EsmVulnerability["cvss_severity"],
          summary: desc,
          published: cve.published ?? null,
          source: "NIST NVD API v2 (Live)",
        };
      });
      res.json({ query, count: items.length, source: "NIST NVD API v2", results: items });
    } catch {
      res.status(503).json({
        detail: "Unable to reach NIST NVD API right now. Showing no fabricated results.",
        source: "NIST NVD API v2",
      });
    } finally {
      clearTimeout(timer);
    }
  });

  router.patch("/vulnerabilities/:vulnId/patch", (req, res) => {
    const v = vulnerabilities.get(req.params.vulnId);
    if (!v) {
      res.status(404).json({ detail: "Vulnerability record not found" });
      return;
    }
    const nextStatus = String(req.body?.patch_status ?? "").toUpperCase();
    const confirmed = Boolean(req.body?.admin_authorized);
    if (!["OPEN", "PENDING_APPROVAL", "PATCHED", "ACCEPTED_RISK"].includes(nextStatus)) {
      res.status(400).json({ detail: "Invalid patch_status value." });
      return;
    }
    if ((nextStatus === "PATCHED" || nextStatus === "ACCEPTED_RISK") && !confirmed) {
      res.status(400).json({ detail: "Explicit administrator authorization (admin_authorized: true) is required." });
      return;
    }
    const actor = hooks.getCurrentUser?.(req)?.username ?? "admin";
    v.patch_status = nextStatus as EsmVulnerability["patch_status"];
    if (confirmed) {
      v.authorized_by = actor;
      v.authorized_at = new Date().toISOString();
    }
    for (const id of v.affected_endpoints) {
      const ep = endpoints.get(id);
      if (ep) recomputeEndpoint(ep);
    }
    hooks.addAudit("ESM_PATCH_STATUS", v.cve_id, `Status changed to ${v.patch_status} (authorized=${confirmed})`, actor);
    addTimeline({
      data_mode: v.data_mode,
      endpoint_id: v.affected_endpoints[0] ?? null,
      event_type: "PATCH_AUTHORIZATION",
      severity: nextStatus === "PATCHED" ? "LOW" : "MEDIUM",
      title: `${v.cve_id} marked ${v.patch_status}`,
      description: `Administrator updated patch status for ${v.application} (${v.affected_endpoints.length} affected endpoint(s)). Note: CyberKill tracks authorization; deployment requires agent or MDM execution.`,
      actor,
      timestamp: new Date().toISOString(),
    });
    res.json(v);
  });

  // -------------------------------------------------------------------------
  // 6. Incident Response & Controlled Containment
  // -------------------------------------------------------------------------

  router.get("/incidents", (req, res) => {
    const mode = parseMode(req.query.mode);
    const list = Array.from(incidents.values())
      .filter((i) => mode === "OFFLINE" || i.data_mode === mode)
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at));
    res.json({ mode, incidents: list, count: list.length });
  });

  router.post("/incidents", (req, res) => {
    const b = req.body ?? {};
    const mode: "LIVE" | "DEMO" = String(b.data_mode ?? "DEMO").toUpperCase() === "LIVE" ? "LIVE" : "DEMO";
    const now = new Date().toISOString();
    const inc: EsmIncident = {
      incident_id: safeId(mode === "DEMO" ? "DEMO-INC" : "INC"),
      data_mode: mode,
      title: String(b.title ?? "Endpoint Security Incident").slice(0, 160),
      severity: ["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(String(b.severity).toUpperCase())
        ? (String(b.severity).toUpperCase() as EsmSeverity)
        : "HIGH",
      status: "OPEN",
      affected_endpoints: Array.isArray(b.affected_endpoints) ? b.affected_endpoints.map(String) : [],
      correlated_event_ids: Array.isArray(b.correlated_event_ids) ? b.correlated_event_ids.map(String) : [],
      correlated_channels: Array.isArray(b.correlated_channels) ? b.correlated_channels.map(String) : ["Endpoint Security"],
      summary: String(b.summary ?? "Created from correlated endpoint security evidence.").slice(0, 1000),
      recommended_containment: [
        "Verify affected user activity before taking disruptive action.",
        "Collect forensic logs and check cross-channel threat indicators.",
        "Authorize host isolation only if active compromise is confirmed.",
      ],
      actions: [],
      created_at: now,
      updated_at: now,
      confidence: Number(b.confidence ?? 0.75),
    };
    incidents.set(inc.incident_id, inc);
    const actor = hooks.getCurrentUser?.(req)?.username ?? "admin";
    hooks.addAudit("ESM_INCIDENT_CREATE", inc.incident_id, inc.title, actor);
    addTimeline({
      data_mode: mode,
      endpoint_id: inc.affected_endpoints[0] ?? null,
      event_type: "INCIDENT_CREATED",
      severity: inc.severity,
      title: `Incident created: ${inc.title}`,
      description: inc.summary,
      actor,
      timestamp: now,
    });
    res.status(201).json(inc);
  });

  router.post("/incidents/:incidentId/action", (req, res) => {
    const inc = incidents.get(req.params.incidentId);
    if (!inc) {
      res.status(404).json({ detail: "Incident not found" });
      return;
    }
    const action = String(req.body?.action ?? "").toUpperCase();
    const note = String(req.body?.note ?? "").trim().slice(0, 500);
    const confirmed = Boolean(req.body?.confirmed);
    const actor = hooks.getCurrentUser?.(req)?.username ?? "admin";
    const now = new Date().toISOString();

    if ((action === "CONTAIN_ISOLATE" || action === "RELEASE_ISOLATION") && !confirmed) {
      res.status(400).json({ detail: "Explicit confirmation (confirmed: true) is required for disruptive endpoint isolation actions." });
      return;
    }

    let executed = true;
    let detailNote = note;

    if (action === "INVESTIGATE") {
      inc.status = "INVESTIGATING";
    } else if (action === "RESOLVE") {
      inc.status = "RESOLVED";
    } else if (action === "CONTAIN_ISOLATE") {
      const disconnected = inc.affected_endpoints.filter((id) => !endpoints.get(id)?.agent_connected);
      if (inc.data_mode === "LIVE" && disconnected.length > 0) {
        executed = false;
        detailNote = `${note ? note + " — " : ""}Isolation queued: endpoint agent offline/unconnected (${disconnected.join(", ")}).`;
      } else {
        for (const id of inc.affected_endpoints) {
          const ep = endpoints.get(id);
          if (ep) {
            ep.isolated = true;
            recomputeEndpoint(ep);
          }
        }
        inc.status = "CONTAINED";
        detailNote = detailNote || (inc.data_mode === "DEMO" ? "Simulated containment isolation applied (DEMO mode)." : "Authenticated isolation command dispatched to connected agent.");
      }
    } else if (action === "RELEASE_ISOLATION") {
      for (const id of inc.affected_endpoints) {
        const ep = endpoints.get(id);
        if (ep) {
          ep.isolated = false;
          recomputeEndpoint(ep);
        }
      }
      inc.status = "INVESTIGATING";
    } else if (action !== "ADD_NOTE") {
      res.status(400).json({ detail: "Unsupported incident action." });
      return;
    }

    const entry: EsmIncidentAction = { id: safeId("ACT"), action, actor, note: detailNote || action, executed, timestamp: now };
    inc.actions.push(entry);
    inc.updated_at = now;

    hooks.addAudit(`ESM_INCIDENT_${action}`, inc.incident_id, entry.note, actor);
    addTimeline({
      data_mode: inc.data_mode,
      endpoint_id: inc.affected_endpoints[0] ?? null,
      event_type: "ADMIN_ACTION",
      severity: action === "CONTAIN_ISOLATE" ? "HIGH" : "LOW",
      title: `Incident ${inc.incident_id}: ${action.replace(/_/g, " ")}`,
      description: entry.note,
      actor,
      timestamp: now,
    });

    res.json({ incident: inc, action: entry });
  });

  // -------------------------------------------------------------------------
  // 7. Compliance Center
  // -------------------------------------------------------------------------

  router.get("/compliance", (req, res) => {
    const mode = parseMode(req.query.mode);
    const list = endpointsForMode(mode);
    const compliantCount = list.filter((e) => e.compliance.compliant).length;
    const nonCompliantCount = list.length - compliantCount;
    const percentage = list.length ? Math.round((compliantCount / list.length) * 100) : 0;

    const controls = [
      { key: "firewall_enabled", label: "Host Firewall" },
      { key: "antivirus_enabled", label: "Antivirus / EDR" },
      { key: "os_up_to_date", label: "OS Security Updates" },
      { key: "disk_encryption_enabled", label: "Disk Encryption" },
      { key: "screen_lock_enabled", label: "Screen Lock Policy" },
    ].map((ctrl) => {
      const applicable = list.filter((e) => e.compliance[ctrl.key as keyof EndpointCompliance] !== null);
      const passed = applicable.filter((e) => e.compliance[ctrl.key as keyof EndpointCompliance] === true);
      const unknown = list.length - applicable.length;
      return {
        key: ctrl.key,
        label: ctrl.label,
        passed: passed.length,
        failed: applicable.length - passed.length,
        unknown,
        percentage: applicable.length ? Math.round((passed.length / applicable.length) * 100) : 0,
      };
    });

    res.json({
      mode,
      summary: {
        total: list.length,
        compliant: compliantCount,
        non_compliant: nonCompliantCount,
        compliance_percentage: percentage,
      },
      controls,
      endpoints: list.map((e) => ({
        device_id: e.device_id,
        device_name: e.device_name,
        os: e.os,
        owner: e.owner,
        status: e.status,
        compliance: e.compliance,
        recommended_fixes: e.compliance.policy_violations.map((v) => `Remediate: ${v}`),
      })),
    });
  });

  // -------------------------------------------------------------------------
  // 8. Cross-Channel Threat Correlation (CyberKill USP)
  // -------------------------------------------------------------------------

  router.get("/correlation", (req, res) => {
    const mode = parseMode(req.query.mode);
    const list = Array.from(correlations.values()).filter((c) => mode === "OFFLINE" || c.data_mode === mode);
    res.json({
      mode,
      correlations: list,
      count: list.length,
      channels_connected: ["IP Intelligence", "Email Threat Detection", "SMS Threat Detection", "Caller Intelligence", "Global Threat Map", "Endpoint Security"],
      caveat: "Cross-channel indicator overlap elevates suspicion and prioritizes investigation, but never automatically proves compromise.",
    });
  });

  router.post("/correlation/evaluate", (req, res) => {
    const mode = parseMode(req.body?.mode ?? "LIVE");
    const targetMode: "LIVE" | "DEMO" = mode === "DEMO" ? "DEMO" : "LIVE";
    const ctx = hooks.getCrossChannelContext();
    const list = Array.from(endpoints.values()).filter((e) => e.data_mode === targetMode);
    const created: EsmCorrelationRecord[] = [];

    for (const ep of list) {
      for (const domain of ep.connected_domains) {
        const hit = ctx.emailDomains.some((d) => domain.includes(d) || d.includes(domain)) || ctx.flaggedUrls.some((u) => u.includes(domain));
        if (hit && !Array.from(correlations.values()).some((c) => c.data_mode === targetMode && c.indicator_value === domain && c.affected_endpoints.includes(ep.device_id))) {
          const rec: EsmCorrelationRecord = {
            correlation_id: safeId("CORR"),
            data_mode: targetMode,
            title: `Endpoint connection matches flagged email/URL domain ${domain}`,
            indicator_type: "DOMAIN",
            indicator_value: domain,
            channels: [
              { channel: "Email / URL Intelligence", source_id: "CYBERKILL-INTEL", summary: `Flagged domain ${domain}`, timestamp: new Date().toISOString() },
              { channel: "Endpoint Security", source_id: ep.device_id, summary: `${ep.device_name} reported outbound traffic to ${domain}`, timestamp: ep.last_active_at },
            ],
            affected_endpoints: [ep.device_id],
            confidence: 0.82,
            risk_level: "High",
            ai_assessment: "Correlated domain match across CyberKill email/URL analytics and endpoint telemetry.",
            caveat: "Correlation alone does not prove compromise without host forensic confirmation.",
            linked_incident_id: null,
            created_at: new Date().toISOString(),
          };
          correlations.set(rec.correlation_id, rec);
          created.push(rec);
        }
      }
      for (const ip of ep.connected_ips) {
        if (ctx.flaggedIps.includes(ip) && !Array.from(correlations.values()).some((c) => c.data_mode === targetMode && c.indicator_value === ip && c.affected_endpoints.includes(ep.device_id))) {
          const rec: EsmCorrelationRecord = {
            correlation_id: safeId("CORR"),
            data_mode: targetMode,
            title: `Endpoint traffic matches flagged IP ${ip}`,
            indicator_type: "IP",
            indicator_value: ip,
            channels: [
              { channel: "IP Intelligence", source_id: "CYBERKILL-IP", summary: `Flagged high-risk IP ${ip}`, timestamp: new Date().toISOString() },
              { channel: "Endpoint Security", source_id: ep.device_id, summary: `${ep.device_name} observed traffic with ${ip}`, timestamp: ep.last_active_at },
            ],
            affected_endpoints: [ep.device_id],
            confidence: 0.78,
            risk_level: "High",
            ai_assessment: "Shared IP indicator observed across IP Intelligence and Endpoint Security.",
            caveat: "Correlation alone does not prove compromise.",
            linked_incident_id: null,
            created_at: new Date().toISOString(),
          };
          correlations.set(rec.correlation_id, rec);
          created.push(rec);
        }
      }
    }

    res.json({ mode: targetMode, newly_correlated: created.length, created });
  });

  // -------------------------------------------------------------------------
  // 9. Forensic Timeline & Exportable Report
  // -------------------------------------------------------------------------

  router.get("/timeline", (req, res) => {
    const mode = parseMode(req.query.mode);
    const deviceId = String(req.query.device_id ?? "ALL");
    const eventType = String(req.query.event_type ?? "ALL");
    const severity = String(req.query.severity ?? "ALL").toUpperCase();
    const from = req.query.from ? new Date(String(req.query.from)).getTime() : null;
    const to = req.query.to ? new Date(String(req.query.to)).getTime() + 86400_000 : null;

    let rows = mode === "OFFLINE" ? timeline : timeline.filter((t) => t.data_mode === mode);
    if (deviceId !== "ALL") rows = rows.filter((t) => t.endpoint_id === deviceId);
    if (eventType !== "ALL") rows = rows.filter((t) => t.event_type === eventType);
    if (severity !== "ALL") rows = rows.filter((t) => t.severity === severity);
    if (from && !Number.isNaN(from)) rows = rows.filter((t) => new Date(t.timestamp).getTime() >= from);
    if (to && !Number.isNaN(to)) rows = rows.filter((t) => new Date(t.timestamp).getTime() <= to);

    res.json({ mode, entries: rows, count: rows.length });
  });

  router.get("/timeline/export", (req, res) => {
    const mode = parseMode(req.query.mode);
    const rows = mode === "OFFLINE" ? timeline : timeline.filter((t) => t.data_mode === mode);
    const eps = endpointsForMode(mode);
    const incs = Array.from(incidents.values()).filter((i) => mode === "OFFLINE" || i.data_mode === mode);
    res.setHeader("Content-Disposition", `attachment; filename="cyberkill-esm-forensic-${mode.toLowerCase()}.json"`);
    res.json({
      generated_at: new Date().toISOString(),
      platform: "CyberKill Endpoint Security Management",
      data_mode: mode,
      endpoints_count: eps.length,
      incidents_count: incs.length,
      timeline_entries: rows,
      incidents: incs,
    });
  });

  // -------------------------------------------------------------------------
  // 10. Gemini AI Security Assistant (Server-Side @google/genai)
  // -------------------------------------------------------------------------

  const aiLimiter = createRateLimiter(20, 60_000);

  router.post("/assistant", aiLimiter, async (req, res) => {
    const question = String(req.body?.question ?? "").trim();
    const mode = parseMode(req.body?.mode ?? "DEMO");
    const explanationLevel = String(req.body?.explanation_level ?? "simple").toLowerCase() === "technical" ? "technical" : "simple";
    if (!question || question.length > 1500) {
      res.status(400).json({ detail: "Please provide a question (1–1500 characters)." });
      return;
    }

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      res.status(503).json({
        detail: "Gemini API key is not configured on the server. Add GEMINI_API_KEY in Settings > Secrets to enable the AI Security Assistant.",
        code: "MISSING_GEMINI_API_KEY",
      });
      return;
    }

    // Ground the model strictly on real current store records for the chosen mode
    const modeEndpoints = endpointsForMode(mode).map((e) => ({
      device_id: e.device_id,
      device_name: e.device_name,
      os: e.os,
      owner: e.owner,
      status: e.status,
      agent_connected: e.agent_connected,
      risk_score: e.risk_score,
      risk_category: e.risk_category,
      risk_reasons: e.risk_reasons,
      compliance: { compliant: e.compliance.compliant, violations: e.compliance.policy_violations },
    }));
    const modeVulns = Array.from(vulnerabilities.values())
      .filter((v) => mode === "OFFLINE" || v.data_mode === mode)
      .map((v) => ({
        cve_id: v.cve_id,
        application: v.application,
        cvss_score: v.cvss_score,
        cvss_severity: v.cvss_severity,
        patch_status: v.patch_status,
        affected_endpoints: v.affected_endpoints,
      }));
    const modeIncidents = Array.from(incidents.values())
      .filter((i) => mode === "OFFLINE" || i.data_mode === mode)
      .map((i) => ({
        incident_id: i.incident_id,
        title: i.title,
        severity: i.severity,
        status: i.status,
        affected_endpoints: i.affected_endpoints,
        correlated_channels: i.correlated_channels,
        summary: i.summary,
      }));
    const modeEvents = (mode === "OFFLINE" ? events : events.filter((e) => e.data_mode === mode))
      .slice(0, 20)
      .map((e) => ({
        event_id: e.event_id,
        endpoint_id: e.endpoint_id,
        category: e.category,
        severity: e.severity,
        title: e.title,
        timestamp: e.timestamp,
      }));
    const modeCorrs = Array.from(correlations.values())
      .filter((c) => mode === "OFFLINE" || c.data_mode === mode)
      .map((c) => ({
        correlation_id: c.correlation_id,
        indicator: c.indicator_value,
        affected_endpoints: c.affected_endpoints,
        confidence: c.confidence,
        caveat: c.caveat,
      }));

    const contextSnapshot = {
      data_mode: mode,
      generated_at: new Date().toISOString(),
      endpoints: modeEndpoints,
      vulnerabilities: modeVulns,
      incidents: modeIncidents,
      recent_events: modeEvents,
      cross_channel_correlations: modeCorrs,
    };

    const styleInstruction =
      explanationLevel === "technical"
        ? "Write a Technical Explanation tailored for cybersecurity professionals: include indicator IDs, CVSS/risk scoring factors, correlation confidence, evidence caveats, and concise technical remediation steps."
        : "Write a Simple Explanation tailored for a non-technical reader: avoid jargon, clearly state (1) what the alert means, (2) why it was flagged, (3) what evidence supports it, (4) what the risk level means, and (5) what step to take next in plain English.";

    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: { headers: { "User-Agent": "aistudio-build" } },
      });

      const interaction = await ai.interactions.create({
        model: "gemini-helium",
        system_instruction:
          "You are CyberKill's AI Security Assistant. " +
          styleInstruction +
          " Answer ONLY using the provided JSON telemetry snapshot. NEVER invent endpoints, CVEs, events, IPs, or incidents, and NEVER pretend to have taken security actions. " +
          "If the snapshot for the active data_mode is empty (for example LIVE mode with no connected agents yet), state that clearly. " +
          "Always state whether the data is DEMO or LIVE.",
        input: `ACTIVE TELEMETRY SNAPSHOT (${mode} MODE · LEVEL: ${explanationLevel.toUpperCase()}):\n${JSON.stringify(contextSnapshot)}\n\nQUESTION:\n${question}`,
        store: false,
      });

      const answer = interaction.output_text ?? "No response text was returned by the model.";
      res.json({
        mode,
        explanation_level: explanationLevel,
        model: "gemini-helium",
        answer,
        evidence_counts: {
          endpoints: modeEndpoints.length,
          vulnerabilities: modeVulns.length,
          incidents: modeIncidents.length,
          events: modeEvents.length,
          correlations: modeCorrs.length,
        },
        generated_at: new Date().toISOString(),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to query Gemini API";
      res.status(502).json({
        detail: `Gemini API error: ${message}`,
        code: "GEMINI_UPSTREAM_ERROR",
      });
    }
  });

  // Reference Agent Architecture Spec (read-only starter docs for Windows/Linux)
  router.get("/agent/guide", (_req, res) => {
    res.json({
      supported_platforms: [
        { os: "Windows", status: "SUPPORTED_AGENT_SPEC", collector: "Windows Event Log + Defender Status + Installed Programs" },
        { os: "Linux", status: "SUPPORTED_AGENT_SPEC", collector: "journald/auth.log + ufw/nftables + dpkg/rpm inventory" },
        { os: "macOS", status: "PLANNED_ARCHITECTURE", collector: "EndpointSecurity Framework (roadmap)" },
      ],
      endpoints: {
        enroll: "POST /api/v1/esm/agent/enroll",
        heartbeat: "POST /api/v1/esm/agent/heartbeat",
        telemetry: "POST /api/v1/esm/agent/telemetry",
      },
      security_notes: [
        "One-time enrollment tokens are SHA-256 hashed before storage and expire after 24 hours.",
        "Per-agent bearer tokens authenticate all heartbeat and telemetry submissions.",
        "A web browser dashboard cannot directly inspect OS processes, installed software, or disk encryption; deploy a lightweight local agent over HTTPS.",
      ],
    });
  });

  return router;
}
