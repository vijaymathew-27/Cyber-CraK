import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import express, { type Request, type Response } from "express";
import { createAuthService } from "./server-auth.ts";
import { createEsmRouter } from "./server-esm.ts";
import { createGlobeService } from "./server-globe.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const HOST = "0.0.0.0";
const IS_PROD = process.env.NODE_ENV === "production";
const FRONTEND_DIR = path.resolve(__dirname, "frontend");
const DIST_DIR = path.resolve(FRONTEND_DIR, "dist");

// ---------------------------------------------------------------------------
// In-Memory State (ephemeral replacement for SQLAlchemy/PostgreSQL/Redis)
// ---------------------------------------------------------------------------

interface ThreatEventRecord {
  id: number;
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
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  confidence_level: number;
  summary: string;
  created_at: string;
}

interface SMSEventRecord {
  id: number;
  sender_id: string;
  message_preview: string;
  authorized_content_scan: boolean;
  risk_score: number;
  risk_level: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  phishing_patterns: string[];
  suspicious_urls: string[];
  explanation: string;
  provider: string;
  provider_message_sid: string | null;
  data_state: string;
  created_at: string;
}

interface LocationSessionRecord {
  session_token: string;
  label: string;
  status: "PENDING" | "ACTIVE" | "STOPPED" | "EXPIRED";
  latitude: number | null;
  longitude: number | null;
  accuracy_meters: number | null;
  last_updated_at: string | null;
  expires_at: string;
  created_at: string;
}

interface PaymentRecord {
  id: string;
  session_id: string;
  recipient_name: string;
  recipient_upi: string;
  is_new_beneficiary: boolean;
  amount: number;
  currency: string;
  risk_score: number;
  risk_level: "LOW" | "MODERATE" | "HIGH" | "CRITICAL";
  decision: string;
  reasons: string[];
  status: string;
  created_at: string;
  is_simulation: boolean;
}

interface UserRecord {
  id: string;
  full_name: string;
  username: string;
  email: string;
  password_hash: string;
  is_verified: boolean;
  created_at: string;
}

interface IncidentRecord {
  id: string;
  risk_level: string;
  risk_score: number;
  status: string;
  summary: string;
  notes: string[];
  created_at: string;
}

interface NotificationRecord {
  id: number;
  severity: string;
  title: string;
  message: string;
  source: string;
  risk_score: number;
  is_read: boolean;
  created_at: string;
}

interface AuditLogRecord {
  id: number;
  action: string;
  actor: string;
  resource: string;
  details: string;
  created_at: string;
}

interface ReportRecord {
  id: string;
  title: string;
  report_type: string;
  summary: string;
  created_at: string;
}

let nextEventId = 1;
let nextSmsId = 1;
let nextNotificationId = 1;
let nextAuditId = 1;

const threatEvents: ThreatEventRecord[] = [];
const smsEvents: SMSEventRecord[] = [];
const locationSessions = new Map<string, LocationSessionRecord>();
const paymentHistory: PaymentRecord[] = [];
const callerReports: { id: string; phone_number: string; category: string; description: string; created_at: string }[] = [];
const emailReports = new Map<string, Record<string, unknown>>();
const urlReports = new Map<string, Record<string, unknown>>();
const ipReports = new Map<string, Record<string, unknown>>();
const deviceReports = new Map<string, Record<string, unknown>>();
const incidents = new Map<string, IncidentRecord>();
const notifications: NotificationRecord[] = [];
const auditLogs: AuditLogRecord[] = [];
const securityReports: ReportRecord[] = [];

const usersByUsername = new Map<string, UserRecord>();
const usersByEmail = new Map<string, UserRecord>();
const sessions = new Map<string, { userId: string; expiresAt: number }>();
const resetTokens = new Map<string, { email: string; expiresAt: number }>();

let notificationPreferences = {
  in_app_enabled: true,
  email_enabled: false,
  sms_enabled: false,
  min_severity: "HIGH",
};

// SSE client registry
const sseClients = new Set<Response>();

function publishThreatEvent(ev: ThreatEventRecord) {
  threatEvents.unshift(ev);
  if (threatEvents.length > 500) threatEvents.length = 500;
  const payload = `event: threat_event\ndata: ${JSON.stringify(ev)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
  globeServiceRef?.onPlatformThreatEvent(ev);
}

let globeServiceRef: ReturnType<typeof createGlobeService> | null = null;

function addAudit(action: string, resource: string, details: string, actor = "system") {
  auditLogs.unshift({
    id: nextAuditId++,
    action,
    actor,
    resource,
    details,
    created_at: new Date().toISOString(),
  });
  if (auditLogs.length > 500) auditLogs.length = 500;
}

function addNotification(severity: string, title: string, message: string, source: string, riskScore: number) {
  const n: NotificationRecord = {
    id: nextNotificationId++,
    severity,
    title,
    message,
    source,
    risk_score: riskScore,
    is_read: false,
    created_at: new Date().toISOString(),
  };
  notifications.unshift(n);
  if (notifications.length > 200) notifications.length = 200;
}

// ---------------------------------------------------------------------------
// Seeded Deterministic KinesisGraph Engine (220 Accounts, 3 Mule Clusters)
// ---------------------------------------------------------------------------

interface GraphAccount {
  account_id: string;
  label: string;
  account_age_days: number;
  device_id: string;
  risk_history_score: number;
  is_merchant: boolean;
  transaction_count: number;
  incoming_volume: number;
  outgoing_volume: number;
  unique_senders: number;
  unique_recipients: number;
  pass_through_ratio: number;
  velocity_per_day: number;
  shared_device_accounts: string[];
  risk_score: number;
  risk_tier: "NORMAL" | "WATCHLIST" | "HIGH_RISK";
  reasons: string[];
  incoming_transfers: { from: string; amount: number; count: number }[];
  outgoing_transfers: { to: string; amount: number; count: number }[];
}

interface GraphEdge {
  source: string;
  target: string;
  amount: number;
  count: number;
  days_ago: number;
}

function createPrng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (1664525 * state + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function buildKinesisGraph() {
  const rand = createPrng(42);
  const randInt = (min: number, max: number) => Math.floor(rand() * (max - min + 1)) + min;
  const randFloat = (min: number, max: number) => rand() * (max - min) + min;
  const sample = <T>(arr: T[], k: number): T[] => {
    const copy = arr.slice();
    for (let i = copy.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1));
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy.slice(0, Math.min(k, copy.length));
  };

  const accounts = new Map<string, GraphAccount>();
  const edgeMap = new Map<string, GraphEdge>();

  const addTx = (src: string, dst: string, amount: number, daysAgo: number) => {
    if (src === dst) return;
    const key = `${src}->${dst}`;
    const existing = edgeMap.get(key);
    if (existing) {
      existing.amount = Number((existing.amount + amount).toFixed(2));
      existing.count += 1;
    } else {
      edgeMap.set(key, { source: src, target: dst, amount: Number(amount.toFixed(2)), count: 1, days_ago: daysAgo });
    }
  };

  const fmtId = (i: number) => `ACC-${String(i).padStart(4, "0")}`;

  for (let i = 1; i <= 220; i++) {
    const id = fmtId(i);
    let age: number;
    let device: string;
    let hist: number;
    let isMerchant = false;
    let label: string;

    if (i <= 175) {
      age = randInt(180, 2400);
      device = `DEV-${String(i).padStart(4, "0")}`;
      hist = Number(randFloat(0, 0.12).toFixed(2));
      label = `Retail User ${i}`;
    } else if (i <= 195) {
      age = randInt(400, 3000);
      device = `DEV-M-${String(i).padStart(4, "0")}`;
      hist = Number(randFloat(0, 0.08).toFixed(2));
      isMerchant = true;
      label = `Merchant ${i - 175}`;
    } else {
      const clusterIdx = Math.floor((i - 196) / 8);
      age = randInt(3, 45);
      device = `DEV-SHARED-${clusterIdx}-${i % 3}`;
      hist = Number(randFloat(0.35, 0.75).toFixed(2));
      label = `Account ${i} (Cluster ${clusterIdx + 1})`;
    }

    accounts.set(id, {
      account_id: id,
      label,
      account_age_days: age,
      device_id: device,
      risk_history_score: hist,
      is_merchant: isMerchant,
      transaction_count: 0,
      incoming_volume: 0,
      outgoing_volume: 0,
      unique_senders: 0,
      unique_recipients: 0,
      pass_through_ratio: 0,
      velocity_per_day: 0,
      shared_device_accounts: [],
      risk_score: 0,
      risk_tier: "NORMAL",
      reasons: [],
      incoming_transfers: [],
      outgoing_transfers: [],
    });
  }

  const normalIds = Array.from({ length: 175 }, (_, i) => fmtId(i + 1));
  const merchantIds = Array.from({ length: 20 }, (_, i) => fmtId(i + 176));
  const normalAndMerch = [...normalIds, ...merchantIds];

  for (const src of normalIds) {
    const targets = sample(normalAndMerch, randInt(2, 4));
    for (const dst of targets) {
      addTx(src, dst, randFloat(250, 8500), randInt(1, 30));
    }
  }

  for (let c = 0; c < 3; c++) {
    const base = 196 + c * 8;
    const clusterAccs: string[] = [];
    for (let i = base; i < Math.min(base + 8, 221); i++) clusterAccs.push(fmtId(i));
    if (clusterAccs.length < 4) continue;
    const entry = clusterAccs[0];
    const aggregator = clusterAccs[1];
    const exit = clusterAccs[clusterAccs.length - 1];

    for (const victim of sample(normalIds, 10)) {
      addTx(victim, entry, randFloat(12000, 48000), 1);
    }
    for (let idx = 0; idx < clusterAccs.length - 1; idx++) {
      addTx(clusterAccs[idx], clusterAccs[idx + 1], randFloat(35000, 95000), 1);
    }
    addTx(entry, aggregator, 62000, 1);
    addTx(aggregator, exit, 58000, 1);
  }

  const edges = Array.from(edgeMap.values());
  const deviceMap = new Map<string, string[]>();
  for (const acc of accounts.values()) {
    const list = deviceMap.get(acc.device_id) ?? [];
    list.push(acc.account_id);
    deviceMap.set(acc.device_id, list);
  }

  for (const e of edges) {
    const src = accounts.get(e.source);
    const dst = accounts.get(e.target);
    if (src) src.outgoing_transfers.push({ to: e.target, amount: e.amount, count: e.count });
    if (dst) dst.incoming_transfers.push({ from: e.source, amount: e.amount, count: e.count });
  }

  for (const acc of accounts.values()) {
    acc.unique_senders = acc.incoming_transfers.length;
    acc.unique_recipients = acc.outgoing_transfers.length;
    acc.incoming_volume = Number(acc.incoming_transfers.reduce((s, t) => s + t.amount, 0).toFixed(2));
    acc.outgoing_volume = Number(acc.outgoing_transfers.reduce((s, t) => s + t.amount, 0).toFixed(2));
    acc.transaction_count =
      acc.incoming_transfers.reduce((s, t) => s + t.count, 0) +
      acc.outgoing_transfers.reduce((s, t) => s + t.count, 0);
    acc.pass_through_ratio =
      acc.incoming_volume > 0 ? Number(Math.min(acc.outgoing_volume / acc.incoming_volume, 1.5).toFixed(3)) : 0;
    acc.velocity_per_day = Number((acc.transaction_count / Math.max(acc.account_age_days, 1)).toFixed(3));
    acc.shared_device_accounts = (deviceMap.get(acc.device_id) ?? []).filter((id) => id !== acc.account_id);

    let score = acc.risk_history_score * 0.35;
    const reasons: string[] = [];
    if (acc.unique_senders >= 6 && acc.pass_through_ratio >= 0.75 && !acc.is_merchant) {
      score += 0.35;
      reasons.push(`High fan-in (${acc.unique_senders} senders) with rapid pass-through (${acc.pass_through_ratio})`);
    }
    if (acc.shared_device_accounts.length > 0 && !acc.is_merchant) {
      score += 0.25;
      reasons.push(`Device fingerprint shared with ${acc.shared_device_accounts.length} other account(s)`);
    }
    if (acc.account_age_days < 60 && (acc.incoming_volume > 25000 || acc.outgoing_volume > 25000)) {
      score += 0.2;
      reasons.push(`Newly created account (${acc.account_age_days} days) moving high volume`);
    }
    if (acc.is_merchant) {
      score = Math.min(score, 0.22);
      reasons.push("Verified high-volume merchant profile (suppressed mule penalty)");
    }
    if (reasons.length === 0) reasons.push("Normal retail activity profile");

    acc.risk_score = Number(Math.min(1, score).toFixed(3));
    acc.risk_tier = acc.risk_score >= 0.65 ? "HIGH_RISK" : acc.risk_score >= 0.35 ? "WATCHLIST" : "NORMAL";
    acc.reasons = reasons;
  }

  // Connected components count (undirected)
  const adj = new Map<string, Set<string>>();
  for (const id of accounts.keys()) adj.set(id, new Set());
  for (const e of edges) {
    adj.get(e.source)?.add(e.target);
    adj.get(e.target)?.add(e.source);
  }
  const visited = new Set<string>();
  let components = 0;
  for (const id of accounts.keys()) {
    if (visited.has(id)) continue;
    components++;
    const stack = [id];
    visited.add(id);
    while (stack.length > 0) {
      const cur = stack.pop()!;
      for (const nxt of adj.get(cur) ?? []) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          stack.push(nxt);
        }
      }
    }
  }

  return {
    accounts,
    edges,
    adj,
    components,
    getOverview() {
      const all = Array.from(accounts.values());
      const highRisk = all.filter((a) => a.risk_tier === "HIGH_RISK");
      const watchlist = all.filter((a) => a.risk_tier === "WATCHLIST");
      const normal = all.filter((a) => a.risk_tier === "NORMAL");
      const topFlagged = [...all].sort((a, b) => b.risk_score - a.risk_score).slice(0, 12);
      return {
        total_accounts: all.length,
        total_edges: edges.length,
        connected_components: components,
        high_risk_count: highRisk.length,
        watchlist_count: watchlist.length,
        normal_count: normal.length,
        top_flagged_accounts: topFlagged,
        is_synthetic_demo: true,
      };
    },
    getCluster(accountId: string) {
      if (!accounts.has(accountId)) return null;
      const seen = new Set<string>([accountId]);
      let frontier = [accountId];
      for (let hop = 0; hop < 2; hop++) {
        const next: string[] = [];
        for (const id of frontier) {
          for (const nb of adj.get(id) ?? []) {
            if (!seen.has(nb) && seen.size < 40) {
              seen.add(nb);
              next.push(nb);
            }
          }
        }
        frontier = next;
      }
      const nodes = Array.from(seen).map((id) => accounts.get(id)!);
      const subEdges = edges
        .filter((e) => seen.has(e.source) && seen.has(e.target))
        .map((e) => ({ source: e.source, target: e.target, amount: e.amount, count: e.count }));
      return { center_account_id: accountId, nodes, edges: subEdges };
    },
    findPath(src: string, dst: string) {
      if (!accounts.has(src) || !accounts.has(dst)) return null;
      const queue: string[][] = [[src]];
      const seen = new Set<string>([src]);
      while (queue.length > 0) {
        const p = queue.shift()!;
        const last = p[p.length - 1];
        if (last === dst) return { found: true, hops: p.length - 1, path: p };
        for (const nb of adj.get(last) ?? []) {
          if (!seen.has(nb)) {
            seen.add(nb);
            queue.push([...p, nb]);
          }
        }
      }
      return { found: false, hops: 0, path: [] };
    },
  };
}

const kinesis = buildKinesisGraph();

// ---------------------------------------------------------------------------
// Helpers: Threat Analyzers, Cookies, Password Hashing
// ---------------------------------------------------------------------------

const TRUSTED_DOMAINS = ["hdfcbank.com", "icicibank.com", "sbi.co.in", "google.com", "paypal.com", "sentinelpay.com", "microsoft.com", "apple.com"];

const ORGANISATION_REGISTRY: Record<
  string,
  { id: string; name: string; official_domains: string[]; authorised_asns: string[]; dmarc_policy: string; verified_date: string }
> = {
  hdfcbank: {
    id: "hdfcbank",
    name: "HDFC Bank Ltd",
    official_domains: ["hdfcbank.com", "hdfcbank.net"],
    authorised_asns: ["AS18207", "AS13335"],
    dmarc_policy: "reject",
    verified_date: "2026-01-15",
  },
  google: {
    id: "google",
    name: "Google LLC",
    official_domains: ["google.com", "gmail.com"],
    authorised_asns: ["AS15169"],
    dmarc_policy: "reject",
    verified_date: "2026-01-12",
  },
  sentinelpay: {
    id: "sentinelpay",
    name: "SentinelPay Technologies",
    official_domains: ["sentinelpay.com", "sentinelpay.io"],
    authorised_asns: ["AS13335"],
    dmarc_policy: "reject",
    verified_date: "2026-02-01",
  },
};

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function checkLookalike(domain: string) {
  const clean = domain.toLowerCase().trim().replace(/^www\./, "");
  if (!clean || TRUSTED_DOMAINS.includes(clean)) {
    return { is_lookalike: false, matched_trusted: null, similarity: 0, reason: null };
  }
  let best = { domain: "", sim: 0 };
  for (const trusted of TRUSTED_DOMAINS) {
    const brand = trusted.split(".")[0];
    const dist = levenshtein(clean, trusted);
    const maxLen = Math.max(clean.length, trusted.length);
    const sim = Number((1 - dist / maxLen).toFixed(2));
    const containsBrand = clean.includes(brand) && clean !== trusted;
    const effectiveSim = containsBrand ? Math.max(sim, 0.85) : sim;
    if (effectiveSim > best.sim) best = { domain: trusted, sim: effectiveSim };
  }
  if (best.sim >= 0.72) {
    return {
      is_lookalike: true,
      matched_trusted: best.domain,
      similarity: best.sim,
      reason: `Domain '${clean}' closely resembles trusted domain '${best.domain}'`,
    };
  }
  return { is_lookalike: false, matched_trusted: null, similarity: best.sim, reason: null };
}

function isPrivateOrBlockedHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (["localhost", "127.0.0.1", "0.0.0.0", "::1", "metadata.google.internal"].includes(h)) return true;
  if (h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("169.254.") || h.startsWith("127.")) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) return true;
  return false;
}

function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    return isPrivateOrBlockedHost(ip);
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    return low === "::1" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:");
  }
  return false;
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const [salt, expected] = stored.split(":");
  if (!salt || !expected) return false;
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return crypto.timingSafeEqual(Buffer.from(derived, "hex"), Buffer.from(expected, "hex"));
}

function parseCookies(cookieHeader?: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function analyzeSmsPayload(senderId: string, messageText: string, authorized: boolean) {
  if (!authorized) {
    return {
      risk_score: 0.15,
      risk_level: "LOW" as const,
      phishing_patterns: [] as string[],
      suspicious_urls: [] as string[],
      explanation: "Content scan not authorized by user; only sender identifier metadata was recorded.",
    };
  }
  const urlRegex = /https?:\/\/[^\s<>"']+/gi;
  const patterns: [string, RegExp][] = [
    ["urgency_action", /\b(urgent|immediately|suspended|locked|verify now|act now|24 hours)\b/i],
    ["credential_request", /\b(otp|pin|password|cvv|ssn|login|verify account|kyc)\b/i],
    ["financial_lure", /\b(prize|winner|refund|tax|bank|transfer|crypto|reward)\b/i],
    ["shortened_link", /https?:\/\/(bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly)\//i],
  ];
  const urls = messageText.match(urlRegex) ?? [];
  const matched = patterns.filter(([, re]) => re.test(messageText)).map(([name]) => name);
  let score = 0.05;
  if (matched.length > 0) score += Math.min(0.55, 0.2 * matched.length);
  if (urls.length > 0) score += Math.min(0.35, 0.2 * urls.length);
  if (/\d/.test(senderId) && senderId.length <= 6) score += 0.1;
  score = Number(Math.min(1, score).toFixed(2));
  const risk_level: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" =
    score >= 0.8 ? "CRITICAL" : score >= 0.6 ? "HIGH" : score >= 0.35 ? "MEDIUM" : "LOW";
  const reasons: string[] = [];
  if (matched.length > 0) reasons.push(`Detected patterns: ${matched.join(", ")}`);
  if (urls.length > 0) reasons.push(`Extracted ${urls.length} URL(s) for threat inspection`);
  if (reasons.length === 0) reasons.push("No known phishing indicators detected in authorized scan");
  return { risk_score: score, risk_level, phishing_patterns: matched, suspicious_urls: urls, explanation: reasons.join("; ") };
}

function computePaymentRisk(body: Record<string, unknown>) {
  const b = (body.behaviour ?? {}) as Record<string, number>;
  let behScore = 0;
  const reasons: string[] = [];
  if ((b.paste_count ?? 0) >= 2) {
    behScore += 0.25;
    reasons.push("Multiple paste events detected — possible coached transfer");
  }
  if ((b.backspace_count ?? 0) >= 6 || (b.field_corrections ?? 0) >= 4) {
    behScore += 0.2;
    reasons.push("Elevated hesitation and field corrections during entry");
  }
  if ((b.pause_count ?? 0) >= 3) {
    behScore += 0.18;
    reasons.push("Repeated mid-entry pauses consistent with phone guidance");
  }
  if ((b.session_duration_ms ?? 0) > 120000) {
    behScore += 0.15;
    reasons.push("Unusually prolonged payment session duration");
  }
  if ((b.navigation_back_count ?? 0) >= 2) {
    behScore += 0.12;
    reasons.push("Repeated back-navigation indicating uncertainty or coercion");
  }
  behScore = Number(Math.min(1, behScore).toFixed(3));

  let score = behScore * 0.55;
  if (body.is_new_beneficiary) {
    score += 0.2;
    reasons.push("New beneficiary not in customer's trusted recipient list");
  }
  const amount = Number(body.amount ?? 0);
  const currency = String(body.currency ?? "INR");
  if (amount >= 50000) {
    score += 0.2;
    reasons.push(`High-value transfer (${currency} ${amount.toLocaleString("en-US", { minimumFractionDigits: 2 })})`);
  } else if (amount >= 10000) {
    score += 0.1;
    reasons.push(`Elevated transfer amount (${currency} ${amount.toLocaleString("en-US", { minimumFractionDigits: 2 })})`);
  }
  score = Number(Math.min(1, score).toFixed(3));
  const risk_level: "LOW" | "MODERATE" | "HIGH" | "CRITICAL" =
    score >= 0.75 ? "CRITICAL" : score >= 0.5 ? "HIGH" : score >= 0.25 ? "MODERATE" : "LOW";
  const decision =
    score >= 0.75
      ? "RECOMMEND_BLOCK_AND_REVIEW"
      : score >= 0.5
        ? "STRONG_WARNING_COOLING_OFF"
        : score >= 0.25
          ? "CONTEXTUAL_WARNING"
          : "ALLOW_WITH_MONITORING";
  if (reasons.length === 0) reasons.push("Normal interaction cadence and known beneficiary pattern");
  return { risk_score: score, behaviour_risk_score: behScore, risk_level, decision, reasons, is_simulation: true };
}

// ---------------------------------------------------------------------------
// Express App & API Routes
// ---------------------------------------------------------------------------

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: false }));

const api = express.Router();

// Authentication, RBAC & User Management Service
const authService = createAuthService({
  addAudit,
  getAuditLogs: (limit = 80) => auditLogs.slice(0, limit),
});

api.use("/auth", authService.authRouter);
api.use("/access-requests", authService.accessRequestRouter);
api.use("/admin", authService.adminRouter);

// Health (public for readiness probe)
api.get("/health", (_req, res) => {
  res.json({
    status: "ok",
    app: process.env.APP_NAME || "CyberKill",
    environment: process.env.ENVIRONMENT || (IS_PROD ? "production" : "development"),
    database: "in-memory",
    auth: "scrypt-session-rbac",
  });
});

// Honest Personalized Dashboard Summary (real backend records only, zero fabricated numbers)
api.get("/dashboard/summary", authService.requireAuth, (req, res) => {
  const user = authService.getUserFromRequest(req)!;
  const pub = authService.getPublicUser(user);
  const env = process.env;
  const allIncidents = Array.from(incidents.values());
  const hasAnyModule = pub.modules.length > 0;

  const integrations = [
    { id: "ipinfo", name: "IPinfo Geolocation", configured: Boolean(env.IPINFO_TOKEN) },
    { id: "abuseipdb", name: "AbuseIPDB", configured: Boolean(env.ABUSEIPDB_API_KEY) },
    { id: "virustotal", name: "VirusTotal", configured: Boolean(env.VIRUSTOTAL_API_KEY) },
    { id: "gemini", name: "Gemini AI Assistant", configured: Boolean(env.GEMINI_API_KEY) },
    { id: "twilio", name: "Twilio SMS", configured: Boolean(env.TWILIO_ACCOUNT_SID && env.TWILIO_AUTH_TOKEN) },
    { id: "smtp", name: "SMTP Email Alerts", configured: Boolean(env.SMTP_HOST && env.SMTP_USER && env.SMTP_PASSWORD) },
  ];
  const connectedCount = integrations.filter((i) => i.configured).length;

  res.json({
    user: pub,
    has_any_module: hasAnyModule,
    data_state: threatEvents.length > 0 || allIncidents.length > 0 ? "LIVE_DATA" : "NO_DATA_AVAILABLE",
    last_updated_at: new Date().toISOString(),
    metrics: {
      open_incidents: authService.hasModule(user, "incidents") ? allIncidents.filter((i) => i.status !== "RESOLVED").length : null,
      high_risk_alerts: authService.hasModule(user, "incidents")
        ? allIncidents.filter((i) => ["HIGH", "CRITICAL"].includes(i.risk_level)).length
        : null,
      ip_checks: authService.hasModule(user, "ip_intel") ? ipReports.size : null,
      email_checks: authService.hasModule(user, "email_security") ? emailReports.size : null,
      sms_checks: authService.hasModule(user, "sms_intel") ? smsEvents.length : null,
      caller_reports: authService.hasModule(user, "caller_intel") ? callerReports.length : null,
      unread_notifications: notifications.filter((n) => !n.is_read).length,
      threat_events: threatEvents.filter((e) => e.data_state !== "TEST").length,
    },
    recent_alerts: notifications.slice(0, 6),
    recent_activity: auditLogs.slice(0, 8),
    integrations: {
      connected_count: connectedCount,
      total_count: integrations.length,
      items: integrations,
    },
  });
});

// Enforce module-level RBAC on core intelligence APIs (webhooks & agent endpoints handle their own tokens)
api.use("/ip", authService.requireModule("ip_intel"), authService.requireWriteAccess);
api.use("/email", authService.requireModule("email_security"), authService.requireWriteAccess);
api.use("/sms", (req, res, next) => {
  if (req.path === "/webhook/twilio") {
    next();
    return;
  }
  authService.requireModule("sms_intel")(req, res, () => authService.requireWriteAccess(req, res, next));
});
api.use("/caller", authService.requireModule("caller_intel"), authService.requireWriteAccess);
api.use("/url", authService.requireModule("threat_correlation", "email_security", "ip_intel"), authService.requireWriteAccess);
api.use("/intelligence", authService.requireModule("incidents", "threat_correlation"), authService.requireWriteAccess);
api.use("/reports", authService.requireModule("reports"), authService.requireWriteAccess);
api.use("/audit", authService.requireModule("user_management", "settings"));

// Dashboard overview
api.get("/dashboard/overview", authService.requireAuth, (_req, res) => {
  const graphOverview = kinesis.getOverview();
  const allIncidents = Array.from(incidents.values());
  res.json({
    total_incidents: allIncidents.length,
    high_risk_incidents: allIncidents.filter((i) => i.risk_level === "HIGH" || i.risk_level === "CRITICAL").length,
    suspicious_payments: paymentHistory.filter((p) => p.risk_level !== "LOW").length,
    phishing_emails_detected: Array.from(emailReports.values()).filter((e) =>
      ["SUSPICIOUS", "HIGH_RISK_PHISHING"].includes(String(e.classification)),
    ).length,
    suspicious_domains: Array.from(urlReports.values()).filter((u) =>
      ["SUSPICIOUS_URL", "HIGH_RISK_PHISHING_URL", "BLOCKED_SSRF_TARGET"].includes(String(u.classification)),
    ).length,
    caller_reputation_alerts: callerReports.length,
    suspicious_ip_indicators: Array.from(ipReports.values()).filter((ip) => Number(ip.risk_score) >= 0.5).length,
    potential_mule_accounts: graphOverview.high_risk_count,
    remote_access_alerts: Array.from(deviceReports.values()).filter((d) =>
      ["HIGH", "CRITICAL"].includes(String(d.risk_level)),
    ).length,
  });
});

// Integrations status (honest env-based reporting)
api.get("/integrations/status", (_req, res) => {
  const env = process.env;
  const providers = [
    {
      id: "ipinfo",
      name: "IPinfo Geolocation",
      category: "IP Intelligence",
      status: env.IPINFO_TOKEN ? "CONNECTED" : "NOT_CONNECTED",
      mode: "lookup",
      required_env: ["IPINFO_TOKEN"],
      description: "Approximate IP geolocation, ASN, ISP, and hosting/VPN detection.",
    },
    {
      id: "abuseipdb",
      name: "AbuseIPDB",
      category: "IP Reputation",
      status: env.ABUSEIPDB_API_KEY ? "CONNECTED" : "NOT_CONNECTED",
      mode: "lookup",
      required_env: ["ABUSEIPDB_API_KEY"],
      description: "Community-reported malicious IP abuse confidence scores.",
    },
    {
      id: "virustotal",
      name: "VirusTotal",
      category: "Threat Intelligence",
      status: env.VIRUSTOTAL_API_KEY ? "CONNECTED" : "NOT_CONNECTED",
      mode: "lookup",
      required_env: ["VIRUSTOTAL_API_KEY"],
      description: "Multi-engine URL, domain, IP, and attachment hash scanning.",
    },
    {
      id: "google_safe_browsing",
      name: "Google Safe Browsing",
      category: "URL Safety",
      status: env.GOOGLE_SAFE_BROWSING_API_KEY ? "CONNECTED" : "NOT_CONNECTED",
      mode: "lookup",
      required_env: ["GOOGLE_SAFE_BROWSING_API_KEY"],
      description: "Real-time malicious URL and phishing site verification.",
    },
    {
      id: "gmail_api",
      name: "Google Gmail API (OAuth)",
      category: "Email Intelligence",
      status: env.GMAIL_CLIENT_ID && env.GMAIL_CLIENT_SECRET ? "CONNECTED" : "NOT_CONNECTED",
      mode: "oauth_periodic",
      required_env: ["GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET"],
      description: "Authorized Gmail inbox header & attachment inspection via OAuth2.",
    },
    {
      id: "microsoft_graph",
      name: "Microsoft Graph Mail (OAuth)",
      category: "Email Intelligence",
      status: env.MICROSOFT_CLIENT_ID && env.MICROSOFT_CLIENT_SECRET ? "CONNECTED" : "NOT_CONNECTED",
      mode: "oauth_periodic",
      required_env: ["MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET"],
      description: "Authorized Microsoft 365 / Outlook mail security inspection.",
    },
    {
      id: "twilio",
      name: "Twilio SMS Gateway",
      category: "SMS & Alerts",
      status: env.TWILIO_ACCOUNT_SID && env.TWILIO_AUTH_TOKEN && env.TWILIO_FROM_NUMBER ? "CONNECTED" : "NOT_CONNECTED",
      mode: "live_webhook_and_delivery",
      required_env: ["TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM_NUMBER"],
      description: "Authorized SMS webhook ingestion and real-time SMS alert delivery.",
    },
    {
      id: "truecaller",
      name: "Caller Reputation API",
      category: "Caller Intelligence",
      status: env.TRUECALLER_API_KEY ? "CONNECTED" : "NOT_CONNECTED",
      mode: "lookup",
      required_env: ["TRUECALLER_API_KEY"],
      description: "Authorized caller ID, spam score, and numbering metadata lookup.",
    },
    {
      id: "smtp",
      name: "SMTP Email Alerts",
      category: "Notifications",
      status: env.SMTP_HOST && env.SMTP_USER && env.SMTP_PASSWORD ? "CONNECTED" : "NOT_CONNECTED",
      mode: "delivery",
      required_env: ["SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD"],
      description: "Automated email alert delivery for critical security incidents.",
    },
  ];
  res.json({
    providers,
    connected_count: providers.filter((p) => p.status === "CONNECTED").length,
    total_count: providers.length,
  });
});

// Events SSE & REST
api.get("/events/stream", authService.requireAuth, (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders?.();
  res.write(`event: connected\ndata: ${JSON.stringify({ status: "connected" })}\n\n`);
  sseClients.add(res);
  const keepAlive = setInterval(() => {
    try {
      res.write(": keepalive\n\n");
    } catch {
      clearInterval(keepAlive);
      sseClients.delete(res);
    }
  }, 25000);
  req.on("close", () => {
    clearInterval(keepAlive);
    sseClients.delete(res);
  });
});

api.get("/events/recent", authService.requireAuth, (req, res) => {
  const limit = Math.min(200, Math.max(1, Number(req.query.limit ?? 50)));
  res.json({ events: threatEvents.slice(0, limit), count: Math.min(limit, threatEvents.length) });
});

api.post("/events/ingest", authService.requireAuth, authService.requireWriteAccess, (req, res) => {
  const body = req.body ?? {};
  const ev: ThreatEventRecord = {
    id: nextEventId++,
    event_type: String(body.event_type ?? "generic"),
    data_state: ["LIVE", "HISTORICAL", "TEST"].includes(String(body.data_state).toUpperCase())
      ? (String(body.data_state).toUpperCase() as "LIVE" | "HISTORICAL" | "TEST")
      : "LIVE",
    source: String(body.source ?? "api_ingest"),
    ip_address: body.ip_address ?? null,
    latitude: body.latitude ?? null,
    longitude: body.longitude ?? null,
    country: body.country ?? null,
    region: body.region ?? null,
    city: body.city ?? null,
    isp: body.isp ?? null,
    asn: body.asn ?? null,
    is_vpn_or_proxy: Boolean(body.is_vpn_or_proxy),
    is_hosting: Boolean(body.is_hosting),
    dest_latitude: body.dest_latitude ?? null,
    dest_longitude: body.dest_longitude ?? null,
    dest_label: body.dest_label ?? null,
    threat_classification: String(body.threat_classification ?? "UNCLASSIFIED"),
    risk_score: Number(body.risk_score ?? 0),
    severity: ["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(String(body.severity).toUpperCase())
      ? (String(body.severity).toUpperCase() as "LOW" | "MEDIUM" | "HIGH" | "CRITICAL")
      : "LOW",
    confidence_level: Number(body.confidence_level ?? 0.5),
    summary: String(body.summary ?? "Ingested threat event"),
    created_at: new Date().toISOString(),
  };
  publishThreatEvent(ev);
  res.status(201).json(ev);
});

// Map events
api.get("/map/events", authService.requireModule("globe"), (req, res) => {
  const states = String(req.query.data_state ?? "LIVE,HISTORICAL")
    .split(",")
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  const category = req.query.category ? String(req.query.category) : null;
  const severity = req.query.severity ? String(req.query.severity).toUpperCase() : null;
  const country = req.query.country ? String(req.query.country) : null;
  const limit = Math.min(500, Math.max(1, Number(req.query.limit ?? 200)));

  const filtered = threatEvents
    .filter((r) => states.includes(r.data_state) && r.latitude != null && r.longitude != null)
    .filter((r) => !category || category === "ALL" || r.event_type === category)
    .filter((r) => !severity || severity === "ALL" || r.severity === severity)
    .filter((r) => !country || country === "ALL" || r.country === country)
    .slice(0, limit);

  res.json({
    events: filtered,
    count: filtered.length,
    countries: Array.from(new Set(filtered.map((r) => r.country).filter(Boolean))).sort(),
    geo_disclaimer: "IP geolocation is approximate and never represents the exact physical location of a person or device.",
  });
});

api.get("/map/events.geojson", authService.requireModule("globe"), (req, res) => {
  const states = String(req.query.data_state ?? "LIVE,HISTORICAL")
    .split(",")
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  const limit = Math.min(500, Math.max(1, Number(req.query.limit ?? 200)));

  const rows = threatEvents
    .filter((r) => states.includes(r.data_state) && r.latitude != null && r.longitude != null)
    .slice(0, limit);

  const features = rows.map((r) => ({
    type: "Feature",
    geometry: { type: "Point", coordinates: [r.longitude, r.latitude] },
    properties: r,
  }));

  res.json({
    type: "FeatureCollection",
    features,
    metadata: {
      count: features.length,
      geo_disclaimer: "IP geolocation is approximate and never represents an exact physical location.",
    },
  });
});

// KinesisGraph
api.get("/graph/overview", (_req, res) => {
  res.json(kinesis.getOverview());
});

api.get("/graph/account/:accountId", (req, res) => {
  const acc = kinesis.accounts.get(req.params.accountId);
  if (!acc) {
    res.status(404).json({ detail: `Account ${req.params.accountId} not found` });
    return;
  }
  res.json(acc);
});

api.get("/graph/cluster/:accountId", (req, res) => {
  const cluster = kinesis.getCluster(req.params.accountId);
  if (!cluster) {
    res.status(404).json({ detail: `Account ${req.params.accountId} not found` });
    return;
  }
  res.json(cluster);
});

api.post("/graph/analyze", (req, res) => {
  const accountId = String(req.body?.account_id ?? "");
  const targetId = req.body?.target_account_id ? String(req.body.target_account_id) : null;
  const acc = kinesis.accounts.get(accountId);
  if (!acc) {
    res.status(404).json({ detail: `Account ${accountId} not found` });
    return;
  }
  res.json({
    account: acc,
    path_analysis: targetId ? kinesis.findPath(accountId, targetId) : null,
  });
});

// Caller Intelligence
const HIGH_RISK_CALLERS = new Set(["+919876543210", "+919000012345", "+918800122334"]);
function lookupCaller(phoneNumber: string, activeCall = false) {
  const normalized = phoneNumber.replace(/[\s()-]/g, "");
  const isValid = /^\+?\d{7,15}$/.test(normalized);
  const flagged = HIGH_RISK_CALLERS.has(normalized) || callerReports.some((r) => r.phone_number === normalized);
  const risk = !isValid ? 0 : flagged ? (activeCall ? 0.94 : 0.86) : 0.24;
  return {
    phone_number: normalized || phoneNumber,
    is_valid: isValid,
    caller_name: flagged ? "Suspected KYC impersonator" : "Unverified caller",
    category: flagged ? "KYC / BANK IMPERSONATION" : "UNCLASSIFIED",
    risk_score: risk,
    risk_level: risk >= 0.75 ? "CRITICAL" : risk >= 0.5 ? "HIGH" : risk >= 0.25 ? "MODERATE" : "LOW",
    report_count: flagged ? 214 + callerReports.filter((r) => r.phone_number === normalized).length : 3,
    provider: "MockCallerProvider (DEMO)",
    is_demo: true,
    warning_message: flagged
      ? "You are attempting a payment while interacting with a caller reported as suspicious. Verify the caller independently before proceeding."
      : null,
    reasons: !isValid
      ? ["Invalid phone number format"]
      : flagged
        ? [
            "Community reports citing bank KYC impersonation",
            "Number linked to prior suspicious payment sessions",
            activeCall ? "Active call correlated with an in-progress payment session" : "Prior active-call payment correlation",
          ]
        : ["Limited community reports", "No high-risk category identified in demo dataset"],
  };
}

api.post("/caller/analyze", (req, res) => {
  const result = lookupCaller(String(req.body?.phone_number ?? ""), Boolean(req.body?.active_call_during_payment));
  addAudit("CALLER_ANALYZE", result.phone_number, `Risk ${result.risk_level}`);
  res.json(result);
});

api.get("/caller/reputation/:number", (req, res) => {
  res.json(lookupCaller(req.params.number, false));
});

api.post("/caller/report", (req, res) => {
  const id = crypto.randomUUID();
  const phone = String(req.body?.phone_number ?? "").replace(/[\s()-]/g, "");
  const entry = {
    id,
    phone_number: phone,
    category: String(req.body?.category ?? "SCAM"),
    description: String(req.body?.description ?? ""),
    created_at: new Date().toISOString(),
  };
  callerReports.push(entry);
  addAudit("CALLER_REPORT", phone, entry.category);
  res.status(201).json(entry);
});

// Email Intelligence
function analyzeEmailPayload(body: Record<string, unknown>) {
  const sender = String(body.sender ?? "");
  const replyTo = body.reply_to ? String(body.reply_to) : null;
  const subject = String(body.subject ?? "");
  const text = `${subject}\n${String(body.body ?? "")}\n${String(body.raw_eml ?? "")}`;
  const domainMatch = sender.match(/@([a-zA-Z0-9.-]+)/);
  const senderDomain = domainMatch ? domainMatch[1].toLowerCase() : null;
  const replyDomainMatch = replyTo?.match(/@([a-zA-Z0-9.-]+)/);
  const replyDomain = replyDomainMatch ? replyDomainMatch[1].toLowerCase() : null;
  const lookalike = senderDomain ? checkLookalike(senderDomain) : { is_lookalike: false, matched_trusted: null, similarity: 0, reason: null };

  const links = text.match(/https?:\/\/[^\s<>"')]+/gi) ?? [];
  const suspiciousLinks = links.filter((u) => {
    try {
      const host = new URL(u).hostname.toLowerCase();
      return checkLookalike(host).is_lookalike || /\.(top|xyz|zip|click|tk|ml)$/i.test(host) || /(login|verify|kyc|secure-)/i.test(u);
    } catch {
      return false;
    }
  });

  const rawHeaders = String(body.raw_headers ?? body.raw_eml ?? "");
  const spf = /spf=pass/i.test(rawHeaders) ? "PASS" : /spf=fail/i.test(rawHeaders) ? "FAIL" : /spf=softfail/i.test(rawHeaders) ? "SOFTFAIL" : "UNKNOWN";
  const dkim = /dkim=pass/i.test(rawHeaders) ? "PASS" : /dkim=fail/i.test(rawHeaders) ? "FAIL" : "MISSING";
  const dmarc = /dmarc=pass/i.test(rawHeaders) ? "PASS" : /dmarc=fail/i.test(rawHeaders) ? "FAIL" : "NONE";

  const indicators: string[] = [];
  let score = 0;
  if (lookalike.is_lookalike) {
    score += 0.35;
    indicators.push(lookalike.reason || "Sender domain resembles a trusted brand");
  }
  if (/\b(urgent|suspended|24 hours|immediately|action required|verify now)\b/i.test(text)) {
    score += 0.2;
    indicators.push("Urgency or account suspension threat language detected");
  }
  if (/\b(password|otp|cvv|credential|re-enter|kyc|login)\b/i.test(text)) {
    score += 0.2;
    indicators.push("Request for sensitive credentials or identity verification");
  }
  if (replyDomain && senderDomain && replyDomain !== senderDomain) {
    score += 0.15;
    indicators.push("Reply-To address uses a different domain from sender");
  }
  if (suspiciousLinks.length > 0) {
    score += 0.2;
    indicators.push(`Contains ${suspiciousLinks.length} suspicious link(s)`);
  }
  if (spf === "FAIL" || spf === "SOFTFAIL" || dmarc === "FAIL") score += 0.1;

  score = Number(Math.min(1, score).toFixed(2));
  const classification = score >= 0.7 ? "HIGH_RISK_PHISHING" : score >= 0.35 ? "SUSPICIOUS" : "LOW_RISK";
  const id = crypto.randomUUID();
  const report = {
    report_id: id,
    sender,
    reply_to: replyTo,
    sender_domain: senderDomain,
    subject,
    lookalike_match: lookalike,
    spf_status: spf,
    dkim_status: dkim,
    dmarc_status: dmarc,
    links,
    suspicious_links: suspiciousLinks,
    content_risk_indicators: indicators.length ? indicators : ["No significant phishing indicators detected"],
    risk_score: score,
    classification,
    created_at: new Date().toISOString(),
  };
  emailReports.set(id, report);
  return report;
}

api.post("/email/analyze", (req, res) => {
  res.json(analyzeEmailPayload(req.body ?? {}));
});

api.post("/email/headers/analyze", (req, res) => {
  res.json(analyzeEmailPayload(req.body ?? {}));
});

api.get("/email/report/:reportId", (req, res) => {
  const report = emailReports.get(req.params.reportId);
  if (!report) {
    res.status(404).json({ detail: "Email report not found" });
    return;
  }
  res.json(report);
});

// URL Intelligence
api.post("/url/analyze", (req, res) => {
  const submitted = String(req.body?.url ?? "").trim();
  const id = crypto.randomUUID();
  let parsed: URL | null = null;
  try {
    parsed = new URL(submitted.includes("://") ? submitted : `https://${submitted}`);
  } catch {
    const invalid = {
      report_id: id,
      submitted_url: submitted,
      is_valid: false,
      ssrf_blocked: false,
      domain: "",
      uses_https: false,
      lookalike_match: null,
      risk_score: 0,
      classification: "INVALID_URL",
      reasons: ["Malformed URL syntax"],
      created_at: new Date().toISOString(),
    };
    urlReports.set(id, invalid);
    res.json(invalid);
    return;
  }

  const ssrfBlocked = isPrivateOrBlockedHost(parsed.hostname) || !["http:", "https:"].includes(parsed.protocol);
  if (ssrfBlocked) {
    const blocked = {
      report_id: id,
      submitted_url: submitted,
      is_valid: true,
      ssrf_blocked: true,
      domain: parsed.hostname,
      uses_https: parsed.protocol === "https:",
      lookalike_match: null,
      risk_score: 0.95,
      classification: "BLOCKED_SSRF_TARGET",
      reasons: ["Target resolves to a private, loopback, or disallowed scheme (SSRF protection)"],
      created_at: new Date().toISOString(),
    };
    urlReports.set(id, blocked);
    res.json(blocked);
    return;
  }

  const lookalike = checkLookalike(parsed.hostname);
  const reasons: string[] = [];
  let score = 0;
  if (lookalike.is_lookalike) {
    score += 0.45;
    reasons.push(lookalike.reason || "Lookalike domain detected");
  }
  if (parsed.protocol !== "https:") {
    score += 0.2;
    reasons.push("Connection does not use HTTPS");
  }
  if (/\.(top|xyz|zip|click|tk|ml)$/i.test(parsed.hostname)) {
    score += 0.25;
    reasons.push("High-risk TLD commonly associated with short-lived phishing campaigns");
  }
  if (/(login|verify|kyc|secure|update-account|wallet)/i.test(parsed.pathname + parsed.search)) {
    score += 0.15;
    reasons.push("URL path contains credential-harvesting keywords");
  }
  score = Number(Math.min(1, score).toFixed(2));
  const classification = score >= 0.7 ? "HIGH_RISK_PHISHING_URL" : score >= 0.35 ? "SUSPICIOUS_URL" : "LOW_RISK_URL";
  const report = {
    report_id: id,
    submitted_url: submitted,
    is_valid: true,
    ssrf_blocked: false,
    domain: parsed.hostname,
    uses_https: parsed.protocol === "https:",
    lookalike_match: lookalike,
    risk_score: score,
    classification,
    reasons: reasons.length ? reasons : ["No high-risk URL indicators detected"],
    created_at: new Date().toISOString(),
  };
  urlReports.set(id, report);
  res.json(report);
});

api.get("/url/report/:reportId", (req, res) => {
  const report = urlReports.get(req.params.reportId);
  if (!report) {
    res.status(404).json({ detail: "URL report not found" });
    return;
  }
  res.json(report);
});

// IP & Organisation Intelligence
const SYNTHETIC_IPS: Record<string, { country: string; asn: string; org: string; vpn: boolean; proxy: boolean; tor: boolean; datacenter: boolean; risk: number; reasons: string[]; lat: number; lon: number; city: string }> = {
  "185.220.101.4": { country: "DE", city: "Frankfurt", lat: 50.1109, lon: 8.6821, asn: "AS205100", org: "Tor Exit Node Network", vpn: false, proxy: true, tor: true, datacenter: true, risk: 0.9, reasons: ["Known Tor exit node", "High-risk anonymizing infrastructure"] },
  "45.133.1.22": { country: "NL", city: "Amsterdam", lat: 52.3676, lon: 4.9041, asn: "AS49981", org: "Bulletproof Hosting Ltd", vpn: true, proxy: true, tor: false, datacenter: true, risk: 0.8, reasons: ["VPN/Proxy hosting indicator", "Datacenter infrastructure"] },
  "142.250.190.46": { country: "US", city: "Mountain View", lat: 37.3861, lon: -122.0839, asn: "AS15169", org: "Google LLC", vpn: false, proxy: false, tor: false, datacenter: true, risk: 0.05, reasons: ["Verified cloud/CDN ASN (Google LLC)"] },
};

api.post("/ip/analyze", (req, res) => {
  const ip = String(req.body?.ip_address ?? "").trim();
  const id = crypto.randomUUID();
  const version = net.isIP(ip);
  if (version === 0) {
    res.json({
      report_id: id,
      ip_address: ip,
      is_valid: false,
      is_public: false,
      country: null,
      asn: null,
      org: null,
      is_vpn: false,
      is_proxy: false,
      is_tor: false,
      is_datacenter: false,
      risk_score: 0,
      provider: "MockIPProvider (DEMO)",
      is_demo: true,
      reasons: ["Invalid IP address format"],
      created_at: new Date().toISOString(),
    });
    return;
  }
  if (isPrivateIp(ip)) {
    res.json({
      report_id: id,
      ip_address: ip,
      is_valid: true,
      is_public: false,
      country: "PRIVATE",
      asn: "PRIVATE",
      org: "Private/Reserved Network",
      is_vpn: false,
      is_proxy: false,
      is_tor: false,
      is_datacenter: false,
      risk_score: 0.1,
      provider: "MockIPProvider (DEMO)",
      is_demo: true,
      reasons: ["Private or reserved IP range"],
      created_at: new Date().toISOString(),
    });
    return;
  }
  const hit = SYNTHETIC_IPS[ip];
  const tor = hit ? hit.tor : ip.startsWith("185.220.");
  const hosting = hit ? hit.vpn : ip.startsWith("45.133.");
  const report = {
    report_id: id,
    ip_address: ip,
    is_valid: true,
    is_public: true,
    country: hit?.country ?? (tor ? "DE" : hosting ? "NL" : "IN"),
    asn: hit?.asn ?? (tor ? "AS205100" : hosting ? "AS49981" : "AS9498"),
    org: hit?.org ?? (tor ? "Tor Exit Node Network" : hosting ? "Bulletproof Hosting Ltd" : "Standard ISP Network"),
    is_vpn: hosting,
    is_proxy: hit?.proxy ?? (tor || hosting),
    is_tor: tor,
    is_datacenter: hit?.datacenter ?? (tor || hosting),
    risk_score: hit?.risk ?? (tor ? 0.9 : hosting ? 0.8 : 0.15),
    provider: "MockIPProvider (DEMO)",
    is_demo: true,
    reasons: hit?.reasons ?? (tor ? ["Known Tor exit node"] : hosting ? ["VPN/Proxy hosting indicator"] : ["No anonymizing indicators in demo dataset"]),
    created_at: new Date().toISOString(),
  };
  ipReports.set(id, report);
  res.json(report);
});

api.post("/ip/geolocate", (req, res) => {
  const ip = String(req.body?.ip_address ?? "").trim();
  const hit = SYNTHETIC_IPS[ip];
  res.json({
    ip_address: ip,
    country: hit?.country ?? "Unknown",
    city: hit?.city ?? "Approximate",
    latitude: hit?.lat ?? null,
    longitude: hit?.lon ?? null,
    asn: hit?.asn ?? null,
    org: hit?.org ?? null,
    provider: "MockIPProvider (DEMO)",
  });
});

api.get("/ip/report/:reportId", (req, res) => {
  const report = ipReports.get(req.params.reportId);
  if (!report) {
    res.status(404).json({ detail: "IP report not found" });
    return;
  }
  res.json(report);
});

api.post("/organisation/verify", (req, res) => {
  const orgId = String(req.body?.organisation_id ?? "").toLowerCase().trim();
  const observedDomain = req.body?.observed_domain ? String(req.body.observed_domain).toLowerCase().trim() : undefined;
  const observedAsn = req.body?.observed_asn ? String(req.body.observed_asn).toUpperCase().trim() : undefined;
  const record = ORGANISATION_REGISTRY[orgId];
  if (!record) {
    res.json({
      organisation_id: orgId,
      status: "INSUFFICIENT_EVIDENCE",
      reasons: ["Organisation not found in Verified Infrastructure Registry"],
    });
    return;
  }
  const domainMatch = observedDomain ? record.official_domains.includes(observedDomain) : undefined;
  const asnMatch = observedAsn ? record.authorised_asns.includes(observedAsn) : undefined;
  let status = "PARTIAL_MATCH";
  if (domainMatch === true && (asnMatch === true || asnMatch === undefined)) status = "VERIFIED_MATCH";
  else if (domainMatch === false || asnMatch === false) status = "MISMATCH";
  res.json({
    organisation_id: record.id,
    organisation_name: record.name,
    status,
    reasons:
      status === "VERIFIED_MATCH"
        ? ["Observed domain matches official registry"]
        : status === "MISMATCH"
          ? ["Observed domain or ASN does not match verified organisation infrastructure"]
          : ["Partial infrastructure evidence provided"],
    registry_record: record,
  });
});

api.get("/organisation/:organisationId", (req, res) => {
  const record = ORGANISATION_REGISTRY[req.params.organisationId.toLowerCase().trim()];
  if (!record) {
    res.status(404).json({ detail: "Organisation not found" });
    return;
  }
  res.json(record);
});

// Device Intelligence
api.post("/device/analyze", (req, res) => {
  const p = req.body ?? {};
  let score = 0;
  const reasons: string[] = [];
  if (Array.isArray(p.remote_apps_installed) && p.remote_apps_installed.length > 0) {
    score += 0.12;
    reasons.push("Remote-access application installed");
  }
  if (p.active_remote_session) {
    score += 0.3;
    reasons.push("Active remote-access session detected");
  }
  if (p.screen_sharing_active) {
    score += 0.18;
    reasons.push("Screen sharing active");
  }
  if (p.accessibility_service_enabled) {
    score += 0.2;
    reasons.push("Accessibility service enabled for an unrecognised app");
  }
  if (p.screen_overlay_active) {
    score += 0.22;
    reasons.push("Screen overlay permission active — possible UI tampering");
  }
  if (p.during_payment_session && score >= 0.4) {
    score += 0.15;
    reasons.push("Suspicious telemetry coincides with a payment session");
  }
  score = Number(Math.min(1, score).toFixed(2));
  const risk_level = score >= 0.75 ? "CRITICAL" : score >= 0.5 ? "HIGH" : score >= 0.25 ? "MODERATE" : "LOW";
  const id = crypto.randomUUID();
  const report = {
    report_id: id,
    risk_score: score,
    risk_level,
    is_simulated_telemetry: true,
    reasons: reasons.length ? reasons : ["No high-risk device indicators in simulated telemetry"],
    created_at: new Date().toISOString(),
  };
  deviceReports.set(id, report);
  res.json(report);
});

api.get("/device/report/:reportId", (req, res) => {
  const report = deviceReports.get(req.params.reportId);
  if (!report) {
    res.status(404).json({ detail: "Device report not found" });
    return;
  }
  res.json(report);
});

// Payment & Behaviour
api.post("/payment/assess", (req, res) => {
  res.json(computePaymentRisk(req.body ?? {}));
});

api.post("/payment/simulate", (req, res) => {
  const body = req.body ?? {};
  const assessment = computePaymentRisk(body);
  const record: PaymentRecord = {
    id: crypto.randomUUID(),
    session_id: String(body.session_id ?? `sess-${Date.now()}`),
    recipient_name: String(body.recipient_name ?? "Recipient"),
    recipient_upi: String(body.recipient_upi ?? ""),
    is_new_beneficiary: Boolean(body.is_new_beneficiary),
    amount: Number(body.amount ?? 0),
    currency: String(body.currency ?? "INR"),
    risk_score: assessment.risk_score,
    risk_level: assessment.risk_level,
    decision: assessment.decision,
    reasons: assessment.reasons,
    status: "SIMULATED_COMPLETED",
    created_at: new Date().toISOString(),
    is_simulation: true,
  };
  paymentHistory.unshift(record);
  if (paymentHistory.length > 200) paymentHistory.length = 200;
  res.json(record);
});

api.get("/payment/history", (req, res) => {
  const limit = Math.min(100, Math.max(1, Number(req.query.limit ?? 20)));
  res.json(paymentHistory.slice(0, limit));
});

// SMS Intelligence
api.post("/sms/analyze", (req, res) => {
  const senderId = String(req.body?.sender_id ?? "").trim();
  const messageText = String(req.body?.message_text ?? "");
  const authorized = Boolean(req.body?.authorized_content_scan);
  const rawState = String(req.body?.data_state ?? "LIVE").toUpperCase();
  const dataState: "LIVE" | "HISTORICAL" | "TEST" = ["LIVE", "HISTORICAL", "TEST"].includes(rawState)
    ? (rawState as "LIVE" | "HISTORICAL" | "TEST")
    : "LIVE";
  if (!senderId) {
    res.status(400).json({ detail: "sender_id is required" });
    return;
  }
  const analysis = analyzeSmsPayload(senderId, messageText, authorized);
  const smsRec: SMSEventRecord = {
    id: nextSmsId++,
    sender_id: senderId,
    message_preview: authorized ? messageText.slice(0, 200) : "[REDACTED - NO CONTENT CONSENT]",
    authorized_content_scan: authorized,
    risk_score: analysis.risk_score,
    risk_level: analysis.risk_level,
    phishing_patterns: analysis.phishing_patterns,
    suspicious_urls: analysis.suspicious_urls,
    explanation: analysis.explanation,
    provider: "user_submission",
    provider_message_sid: null,
    data_state: dataState,
    created_at: new Date().toISOString(),
  };
  smsEvents.unshift(smsRec);

  publishThreatEvent({
    id: nextEventId++,
    event_type: "sms_threat",
    data_state: dataState,
    source: "sms_intelligence",
    ip_address: null,
    latitude: null,
    longitude: null,
    country: null,
    region: null,
    city: null,
    isp: null,
    asn: null,
    is_vpn_or_proxy: false,
    is_hosting: false,
    dest_latitude: null,
    dest_longitude: null,
    dest_label: null,
    threat_classification: `SMS_${analysis.risk_level}_RISK`,
    risk_score: analysis.risk_score,
    severity: analysis.risk_level,
    confidence_level: authorized ? 0.8 : 0.3,
    summary: `SMS from ${senderId}: ${analysis.explanation}`,
    created_at: smsRec.created_at,
  });

  if (dataState !== "TEST" && (analysis.risk_level === "HIGH" || analysis.risk_level === "CRITICAL")) {
    addNotification(analysis.risk_level, `SMS Threat (${analysis.risk_level}) from ${senderId}`, analysis.explanation, "sms_intelligence", analysis.risk_score);
  }
  res.json(smsRec);
});

api.post("/sms/webhook/twilio", (req, res) => {
  const from = String(req.body?.From ?? "");
  const body = String(req.body?.Body ?? "");
  const sid = String(req.body?.MessageSid ?? "");
  if (!from) {
    res.status(400).json({ detail: "Missing From parameter" });
    return;
  }
  const analysis = analyzeSmsPayload(from, body, true);
  const smsRec: SMSEventRecord = {
    id: nextSmsId++,
    sender_id: from,
    message_preview: body.slice(0, 200),
    authorized_content_scan: true,
    risk_score: analysis.risk_score,
    risk_level: analysis.risk_level,
    phishing_patterns: analysis.phishing_patterns,
    suspicious_urls: analysis.suspicious_urls,
    explanation: analysis.explanation,
    provider: "twilio_webhook",
    provider_message_sid: sid || null,
    data_state: "LIVE",
    created_at: new Date().toISOString(),
  };
  smsEvents.unshift(smsRec);
  res.json({ status: "received", id: smsRec.id, risk_level: smsRec.risk_level });
});

api.get("/sms/events", (req, res) => {
  const states = String(req.query.data_state ?? "LIVE,HISTORICAL")
    .split(",")
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  const limit = Math.min(200, Math.max(1, Number(req.query.limit ?? 50)));
  const rows = smsEvents.filter((r) => states.includes(r.data_state)).slice(0, limit);
  res.json({ events: rows, count: rows.length });
});

// Location Share (Consent-based)
function checkLocationExpiry(sess: LocationSessionRecord) {
  if (new Date(sess.expires_at).getTime() <= Date.now() && sess.status !== "STOPPED" && sess.status !== "EXPIRED") {
    sess.status = "EXPIRED";
  }
  return sess;
}

api.post("/location-share/sessions", (req, res) => {
  const token = crypto.randomBytes(18).toString("base64url");
  const mins = Math.min(60, Math.max(5, Number(req.body?.expires_in_minutes ?? 15)));
  const now = new Date();
  const expiresAt = new Date(now.getTime() + mins * 60_000).toISOString();
  const sess: LocationSessionRecord = {
    session_token: token,
    label: String(req.body?.label ?? "Authorized Verification Session").slice(0, 128),
    status: "PENDING",
    latitude: null,
    longitude: null,
    accuracy_meters: null,
    last_updated_at: null,
    expires_at: expiresAt,
    created_at: now.toISOString(),
  };
  locationSessions.set(token, sess);
  res.json({ ...sess, share_path: `/share-location/${token}` });
});

api.get("/location-share/sessions", (_req, res) => {
  const list = Array.from(locationSessions.values())
    .map(checkLocationExpiry)
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
    .slice(0, 30);
  res.json({ sessions: list });
});

api.get("/location-share/sessions/:token", (req, res) => {
  const sess = locationSessions.get(req.params.token);
  if (!sess) {
    res.status(404).json({ detail: "Location sharing session not found" });
    return;
  }
  res.json(checkLocationExpiry(sess));
});

api.post("/location-share/sessions/:token/update", (req, res) => {
  if (!req.body?.consent_granted) {
    res.status(403).json({ detail: "Explicit recipient consent is required." });
    return;
  }
  const sess = locationSessions.get(req.params.token);
  if (!sess) {
    res.status(404).json({ detail: "Session not found" });
    return;
  }
  checkLocationExpiry(sess);
  if (sess.status === "STOPPED" || sess.status === "EXPIRED") {
    res.status(400).json({ detail: `Session is ${sess.status}` });
    return;
  }
  const nowIso = new Date().toISOString();
  sess.status = "ACTIVE";
  sess.latitude = Number(req.body.latitude);
  sess.longitude = Number(req.body.longitude);
  sess.accuracy_meters = req.body.accuracy_meters != null ? Number(req.body.accuracy_meters) : null;
  sess.last_updated_at = nowIso;

  publishThreatEvent({
    id: nextEventId++,
    event_type: "location_share",
    data_state: "LIVE",
    source: "consent_geolocation",
    ip_address: null,
    latitude: sess.latitude,
    longitude: sess.longitude,
    country: null,
    region: null,
    city: null,
    isp: null,
    asn: null,
    is_vpn_or_proxy: false,
    is_hosting: false,
    dest_latitude: null,
    dest_longitude: null,
    dest_label: null,
    threat_classification: "CONSENT_LOCATION_SHARE",
    risk_score: 0.1,
    severity: "LOW",
    confidence_level: 0.95,
    summary: `Consent-based location update for '${sess.label}' (accuracy: ${sess.accuracy_meters ?? "N/A"}m)`,
    created_at: nowIso,
  });

  res.json({ status: sess.status, last_updated_at: nowIso });
});

api.post("/location-share/sessions/:token/stop", (req, res) => {
  const sess = locationSessions.get(req.params.token);
  if (!sess) {
    res.status(404).json({ detail: "Session not found" });
    return;
  }
  sess.status = "STOPPED";
  res.json({ status: "STOPPED" });
});

// Unified Intelligence & Incidents
api.get("/intelligence/incidents", (_req, res) => {
  res.json(Array.from(incidents.values()));
});

api.get("/intelligence/report/:incidentId", (req, res) => {
  const inc = incidents.get(req.params.incidentId);
  if (!inc) {
    res.status(404).json({ detail: "Incident not found" });
    return;
  }
  res.json(inc);
});

api.patch("/intelligence/report/:incidentId", (req, res) => {
  let inc = incidents.get(req.params.incidentId);
  if (!inc) {
    inc = {
      id: req.params.incidentId,
      risk_level: "HIGH",
      risk_score: 0.72,
      status: "OPEN",
      summary: "Tracked investigation",
      notes: [],
      created_at: new Date().toISOString(),
    };
    incidents.set(inc.id, inc);
  }
  if (req.body?.status) inc.status = String(req.body.status);
  if (req.body?.note) inc.notes.push(String(req.body.note));
  res.json({ incident_id: inc.id, status: inc.status, notes: inc.notes });
});

api.post("/intelligence/correlate", (req, res) => {
  const signals = Array.isArray(req.body?.signals) ? req.body.signals : [];
  const score = Number(Math.min(1, signals.length * 0.25).toFixed(2));
  const risk_level = score >= 0.75 ? "CRITICAL" : score >= 0.5 ? "HIGH" : score >= 0.25 ? "MODERATE" : "LOW";
  const id = crypto.randomUUID();
  const inc: IncidentRecord = {
    id,
    risk_level,
    risk_score: score,
    status: "OPEN",
    summary: `Correlated ${signals.length} signal(s)`,
    notes: [],
    created_at: new Date().toISOString(),
  };
  incidents.set(id, inc);
  res.json(inc);
});

api.post("/intelligence/assess", (req, res) => {
  const payment = computePaymentRisk(req.body ?? {});
  const id = crypto.randomUUID();
  const inc: IncidentRecord = {
    id,
    risk_level: payment.risk_level,
    risk_score: payment.risk_score,
    status: "OPEN",
    summary: payment.reasons[0] ?? "Unified assessment completed",
    notes: [],
    created_at: new Date().toISOString(),
  };
  incidents.set(id, inc);
  res.json({ incident_id: id, ...payment });
});

// Legacy inline auth routes replaced by authService.authRouter above

// Audit, Notifications, Reports
api.get("/audit/logs", (req, res) => {
  const limit = Math.min(200, Math.max(1, Number(req.query.limit ?? 50)));
  res.json({ logs: auditLogs.slice(0, limit), count: Math.min(limit, auditLogs.length) });
});

api.get("/notifications", authService.requireAuth, (_req, res) => {
  res.json({
    notifications,
    unread_count: notifications.filter((n) => !n.is_read).length,
  });
});

api.patch("/notifications/:id/read", authService.requireAuth, (req, res) => {
  const target = notifications.find((n) => n.id === Number(req.params.id));
  if (!target) {
    res.status(404).json({ detail: "Notification not found" });
    return;
  }
  target.is_read = true;
  res.json(target);
});

api.post("/notifications/read-all", authService.requireAuth, (_req, res) => {
  for (const n of notifications) n.is_read = true;
  res.json({ status: "ok" });
});

api.get("/notifications/preferences", authService.requireAuth, (_req, res) => {
  res.json(notificationPreferences);
});

api.put("/notifications/preferences", authService.requireAuth, authService.requireWriteAccess, (req, res) => {
  notificationPreferences = { ...notificationPreferences, ...(req.body ?? {}) };
  res.json(notificationPreferences);
});

api.get("/reports", (_req, res) => {
  res.json({ reports: securityReports, count: securityReports.length });
});

api.get("/reports/live-summary", (_req, res) => {
  const allIncidents = Array.from(incidents.values());
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const inc of allIncidents) {
    const k = inc.risk_level.toUpperCase();
    if (k === "CRITICAL") bySeverity.CRITICAL += 1;
    else if (k === "HIGH") bySeverity.HIGH += 1;
    else if (k === "MODERATE" || k === "MEDIUM") bySeverity.MEDIUM += 1;
    else bySeverity.LOW += 1;
  }
  res.json({
    generated_at: new Date().toISOString(),
    data_state:
      allIncidents.length > 0 || ipReports.size > 0 || emailReports.size > 0 || smsEvents.length > 0 || threatEvents.length > 0
        ? "LIVE_DATA"
        : "NO_DATA_AVAILABLE",
    counts: {
      incidents_total: allIncidents.length,
      ip_analyses: ipReports.size,
      email_analyses: emailReports.size,
      url_analyses: urlReports.size,
      sms_events: smsEvents.length,
      caller_reports: callerReports.length,
      device_analyses: deviceReports.size,
      threat_events: threatEvents.filter((e) => e.data_state !== "TEST").length,
      saved_reports: securityReports.length,
    },
    incidents_by_severity: bySeverity,
    recent_incidents: allIncidents.slice(0, 10),
    reports: securityReports,
  });
});

api.post("/reports/generate", (req, res) => {
  const actor = authService.getUserFromRequest(req);
  const rec: ReportRecord = {
    id: crypto.randomUUID(),
    title: String(req.body?.title ?? "CyberKill Security Summary").slice(0, 120),
    report_type: String(req.body?.report_type ?? "INCIDENT_SUMMARY").slice(0, 60),
    summary: `Generated from actual records: ${incidents.size} incident(s), ${ipReports.size} IP check(s), ${emailReports.size} email scan(s), ${smsEvents.length} SMS event(s), and ${threatEvents.filter((e) => e.data_state !== "TEST").length} threat event(s).`,
    created_at: new Date().toISOString(),
  };
  securityReports.unshift(rec);
  addAudit("REPORT_GENERATED", rec.id, rec.title, actor?.username ?? "system");
  res.status(201).json(rec);
});

// Endpoint Security Management (ESM) module (protected by endpoint_security RBAC; /agent/* uses its own agent bearer token)
api.use(
  "/esm",
  (req, res, next) => {
    if (req.path.startsWith("/agent/")) {
      next();
      return;
    }
    authService.requireModule("endpoint_security")(req, res, () => authService.requireWriteAccess(req, res, next));
  },
  createEsmRouter({
    publishGlobalEvent: (ev) => {
      publishThreatEvent({
        id: nextEventId++,
        event_type: ev.event_type,
        data_state: ev.data_state,
        source: ev.source,
        ip_address: ev.ip_address ?? null,
        latitude: null,
        longitude: null,
        country: null,
        region: null,
        city: null,
        isp: null,
        asn: null,
        is_vpn_or_proxy: false,
        is_hosting: false,
        dest_latitude: null,
        dest_longitude: null,
        dest_label: null,
        threat_classification: ev.threat_classification,
        risk_score: ev.risk_score,
        severity: ev.severity,
        confidence_level: ev.confidence_level,
        summary: ev.summary,
        created_at: new Date().toISOString(),
      });
    },
    addAudit,
    addNotification,
    getCrossChannelContext: () => ({
      emailDomains: Array.from(emailReports.values())
        .map((r) => String(r.sender_domain ?? ""))
        .filter(Boolean),
      flaggedUrls: Array.from(urlReports.values())
        .filter((u) => Number(u.risk_score) >= 0.5)
        .map((u) => String(u.domain ?? u.submitted_url ?? ""))
        .filter(Boolean),
      flaggedIps: Array.from(ipReports.values())
        .filter((ip) => Number(ip.risk_score) >= 0.5)
        .map((ip) => String(ip.ip_address ?? ""))
        .filter(Boolean),
      flaggedSmsSenders: smsEvents
        .filter((s) => s.risk_level === "HIGH" || s.risk_level === "CRITICAL")
        .map((s) => s.sender_id),
      flaggedCallers: callerReports.map((c) => c.phone_number),
      totalCyberKillIncidents: incidents.size,
    }),
    getCurrentUser: (req) => {
      const user = authService.getUserFromRequest(req);
      return user ? { username: user.username, email: user.email } : null;
    },
  }),
);

// Real-Time 3D Threat Intelligence Globe API (protected by globe module RBAC, available at /api/globe and /api/v1/globe)
const globeService = createGlobeService({
  getPlatformEvents: () => threatEvents,
  getIncidentCount: () => incidents.size,
  addAudit,
  getCurrentUser: (req) => {
    const user = authService.getUserFromRequest(req);
    return user ? { username: user.username, email: user.email } : null;
  },
});
globeServiceRef = globeService;
api.use("/globe", authService.requireModule("globe"), authService.requireWriteAccess, globeService.router);

// Fallback for unmigrated backend routes
api.use((_req, res) => {
  res.status(501).json({ error: "Not yet migrated" });
});

app.use("/api/globe", authService.requireModule("globe"), authService.requireWriteAccess, globeService.router);
app.use("/api/v1", api);

// ---------------------------------------------------------------------------
// Frontend Serving (Vite middleware in dev, static dist in prod)
// ---------------------------------------------------------------------------

async function loadVite() {
  const localViteEntry = path.join(FRONTEND_DIR, "node_modules/vite/dist/node/index.js");
  if (fs.existsSync(localViteEntry)) {
    return import(pathToFileURL(localViteEntry).href);
  }
  const specifier = "vite";
  return import(specifier);
}

async function start() {
  if (!IS_PROD && fs.existsSync(path.join(FRONTEND_DIR, "index.html"))) {
    const { createServer: createViteServer } = await loadVite();
    const vite = await createViteServer({
      configFile: path.join(FRONTEND_DIR, "vite.config.ts"),
      server: { middlewareMode: true, host: HOST, port: PORT, allowedHosts: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(DIST_DIR)) {
    app.use(express.static(DIST_DIR));
    app.use((_req, res) => {
      res.sendFile(path.join(DIST_DIR, "index.html"));
    });
  } else {
    app.use((_req, res) => {
      res.status(200).send("CyberKill API running. Build frontend with npm run build.");
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`CyberKill running at http://${HOST}:${PORT}`);
  });
}

start().catch((err) => {
  console.error("Failed to start CyberKill server:", err);
  process.exit(1);
});
