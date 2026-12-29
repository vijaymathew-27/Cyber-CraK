// Deterministic, internally consistent synthetic dataset for CyberCraK DEMO MODE.
// Zero randomness: records stay identical across page refreshes and cross-link across modules.
// Strictly never used in LIVE MODE.

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface DemoIpRecord {
  id: string;
  ip_address: string;
  country: string;
  country_code: string;
  city: string;
  isp: string;
  asn: string;
  reputation_score: number; // 0 (clean) – 100 (high risk)
  threat_category: string;
  severity: Severity;
  detected_at: string;
  analysis_result: string;
  is_vpn_or_proxy: boolean;
  linked_incident_id: string | null;
  latitude: number;
  longitude: number;
}

export interface DemoEmailRecord {
  id: string;
  sender: string;
  reply_to: string;
  subject: string;
  classification: "Phishing" | "Suspicious" | "Spoofed Sender" | "Benign";
  spf: "PASS" | "FAIL" | "SOFTFAIL";
  dkim: "PASS" | "FAIL" | "MISSING";
  dmarc: "PASS" | "FAIL" | "NONE";
  suspicious_indicators: string[];
  risk_level: Severity;
  risk_score: number;
  detected_at: string;
  analysis_result: string;
  linked_url: string | null;
  linked_incident_id: string | null;
}

export interface DemoSmsRecord {
  id: string;
  sender: string;
  message_content: string;
  detected_patterns: string[];
  classification: "Smishing" | "Financial Scam" | "Delivery Lure" | "Suspicious" | "Normal";
  risk_level: Severity;
  risk_score: number;
  detected_at: string;
  linked_incident_id: string | null;
}

export interface DemoCallerRecord {
  id: string;
  caller_number: string;
  carrier: string;
  region: string;
  country: string;
  reputation_status: "Reported Scam" | "Suspicious VoIP" | "Impersonation" | "Unknown" | "Verified Business";
  risk_score: number;
  risk_level: Severity;
  risk_assessment: string;
  report_count: number;
  detected_at: string;
  linked_incident_id: string | null;
}

export interface DemoEndpointRecord {
  id: string;
  device_name: string;
  device_id: string;
  os: "Windows 11 Pro" | "macOS 15.2" | "Ubuntu 24.04 LTS";
  ip_address: string;
  owner: string;
  department: string;
  status: "Critical" | "Warning" | "Monitoring" | "Protected" | "Offline";
  last_checkin: string;
  security_health: number; // 0–100
  vulnerabilities_open: number;
  vulnerability_status: "Critical Patch Missing" | "Updates Pending" | "Up to Date" | "Unreachable";
  risk_score: number;
  recent_events: { time: string; title: string; severity: Severity }[];
  linked_incident_id: string | null;
}

export interface DemoIncidentRecord {
  id: string;
  title: string;
  event_source: string;
  severity: Severity;
  status: "OPEN" | "INVESTIGATING" | "CONTAINED" | "RESOLVED";
  detected_at: string;
  summary: string;
  associated_indicators: { type: string; value: string; channel: string }[];
  evidence: { source: string; detail: string; relation: "CONFIRMED" | "POSSIBLE_ASSOCIATION" }[];
  timeline: { time: string; event: string; actor: string }[];
  notes: string[];
  recommended_response: string[];
}

export interface DemoCorrelationChain {
  id: string;
  incident_id: string;
  title: string;
  confidence: number;
  risk_level: Severity;
  summary: string;
  steps: {
    step: number;
    channel: string;
    label: string;
    indicator: string;
    detail: string;
    timestamp: string;
    relation: "CONFIRMED" | "POSSIBLE_ASSOCIATION";
  }[];
  caveat: string;
  recommended_next_steps: string[];
}

export interface DemoSecurityEvent {
  id: string;
  timestamp: string;
  source: "IP Intelligence" | "Email Security" | "SMS Intelligence" | "Caller Intelligence" | "Endpoint Security";
  title: string;
  indicator: string;
  severity: Severity;
  status: "Open" | "Investigating" | "Contained" | "Resolved";
  linked_route: string;
  linked_incident_id: string | null;
}

export interface DemoAnalyticsBundle {
  activity_trend: {
    date: string;
    total: number;
    high_risk: number;
    incidents: number;
    endpoints: number;
  }[];
  category_distribution: { category: string; count: number }[];
  severity_distribution: { name: string; count: number; color: string }[];
  endpoint_health_summary: { status: string; count: number; color: string }[];
  country_activity: { country: string; events: number; high_risk: number }[];
  module_activity: { module: string; checks: number; alerts: number }[];
}

export const DEMO_SNAPSHOT_TIME = "2026-12-29T10:30:00Z";

export const DEMO_IP_RECORDS: DemoIpRecord[] = [
  {
    id: "IP-9001",
    ip_address: "185.220.101.47",
    country: "Germany",
    country_code: "DE",
    city: "Frankfurt",
    isp: "Synthetic Relay Network GmbH",
    asn: "AS205100",
    reputation_score: 91,
    threat_category: "Credential Phishing Hosting",
    severity: "CRITICAL",
    detected_at: "2026-12-29T09:42:00Z",
    analysis_result: "Address matches the synthetic phishing portal referenced in email EML-401 and contacted by workstation WKST-FIN-04.",
    is_vpn_or_proxy: true,
    linked_incident_id: "INC-2041",
    latitude: 50.1109,
    longitude: 8.6821,
  },
  {
    id: "IP-9002",
    ip_address: "91.214.124.18",
    country: "Netherlands",
    country_code: "NL",
    city: "Amsterdam",
    isp: "Demo Cloud VPS BV",
    asn: "AS49870",
    reputation_score: 84,
    threat_category: "Command & Control Beacon",
    severity: "CRITICAL",
    detected_at: "2026-12-29T09:18:00Z",
    analysis_result: "Repeated outbound connections observed every 15 minutes from an isolated finance workstation.",
    is_vpn_or_proxy: true,
    linked_incident_id: "INC-2045",
    latitude: 52.3676,
    longitude: 4.9041,
  },
  {
    id: "IP-9003",
    ip_address: "103.145.13.92",
    country: "Singapore",
    country_code: "SG",
    city: "Singapore",
    isp: "APAC Hosting Demo Pte",
    asn: "AS138915",
    reputation_score: 76,
    threat_category: "SMS Redirect Infrastructure",
    severity: "HIGH",
    detected_at: "2026-12-29T08:50:00Z",
    analysis_result: "Hosts a short-link redirect matching payroll scam SMS messages in incident INC-2042.",
    is_vpn_or_proxy: false,
    linked_incident_id: "INC-2042",
    latitude: 1.3521,
    longitude: 103.8198,
  },
  {
    id: "IP-9004",
    ip_address: "45.142.212.61",
    country: "United Kingdom",
    country_code: "GB",
    city: "London",
    isp: "NorthSea Transit Demo",
    asn: "AS208323",
    reputation_score: 72,
    threat_category: "SSH Brute-Force Scanner",
    severity: "HIGH",
    detected_at: "2026-12-29T08:11:00Z",
    analysis_result: "Automated login attempts targeting port 22 on SRV-PROD-API-02.",
    is_vpn_or_proxy: true,
    linked_incident_id: "INC-2043",
    latitude: 51.5072,
    longitude: -0.1276,
  },
  {
    id: "IP-9005",
    ip_address: "198.54.117.211",
    country: "United States",
    country_code: "US",
    city: "Ashburn",
    isp: "Example Edge Cloud Inc.",
    asn: "AS22612",
    reputation_score: 68,
    threat_category: "Lookalike Domain Parking",
    severity: "HIGH",
    detected_at: "2026-12-29T07:29:00Z",
    analysis_result: "DNS history ties this server to a newly registered payroll lookalike domain.",
    is_vpn_or_proxy: false,
    linked_incident_id: "INC-2041",
    latitude: 39.0438,
    longitude: -77.4874,
  },
  {
    id: "IP-9006",
    ip_address: "177.54.148.33",
    country: "Brazil",
    country_code: "BR",
    city: "São Paulo",
    isp: "SulNet Telecom Demo",
    asn: "AS262589",
    reputation_score: 54,
    threat_category: "Credential Stuffing",
    severity: "MEDIUM",
    detected_at: "2026-12-28T22:15:00Z",
    analysis_result: "Burst of 38 failed SSO logins across 5 user accounts within 4 minutes.",
    is_vpn_or_proxy: true,
    linked_incident_id: null,
    latitude: -23.5505,
    longitude: -46.6333,
  },
  {
    id: "IP-9007",
    ip_address: "118.27.114.55",
    country: "Japan",
    country_code: "JP",
    city: "Tokyo",
    isp: "Kanto Fiber Demo",
    asn: "AS7506",
    reputation_score: 48,
    threat_category: "Suspicious Proxy Exit",
    severity: "MEDIUM",
    detected_at: "2026-12-28T19:40:00Z",
    analysis_result: "Single login event from an anonymous proxy outside usual operating hours.",
    is_vpn_or_proxy: true,
    linked_incident_id: null,
    latitude: 35.6762,
    longitude: 139.6503,
  },
  {
    id: "IP-9008",
    ip_address: "152.58.92.14",
    country: "India",
    country_code: "IN",
    city: "Bengaluru",
    isp: "MetroBroadband Demo",
    asn: "AS55836",
    reputation_score: 42,
    threat_category: "VoIP Call Origin",
    severity: "MEDIUM",
    detected_at: "2026-12-28T16:05:00Z",
    analysis_result: "Possible association with SIP gateway reported in caller impersonation alert CAL-701.",
    is_vpn_or_proxy: false,
    linked_incident_id: "INC-2044",
    latitude: 12.9716,
    longitude: 77.5946,
  },
  {
    id: "IP-9009",
    ip_address: "197.210.76.8",
    country: "Nigeria",
    country_code: "NG",
    city: "Lagos",
    isp: "WestCoast Access Demo",
    asn: "AS29465",
    reputation_score: 59,
    threat_category: "Phishing Clickback",
    severity: "MEDIUM",
    detected_at: "2026-12-28T13:22:00Z",
    analysis_result: "Probe request observed against exposed invoice verification link.",
    is_vpn_or_proxy: false,
    linked_incident_id: "INC-2041",
    latitude: 6.5244,
    longitude: 3.3792,
  },
  {
    id: "IP-9010",
    ip_address: "13.236.91.104",
    country: "Australia",
    country_code: "AU",
    city: "Sydney",
    isp: "CloudRegion Demo AU",
    asn: "AS16509",
    reputation_score: 14,
    threat_category: "Benign Cloud Traffic",
    severity: "LOW",
    detected_at: "2026-12-28T11:02:00Z",
    analysis_result: "Verified vendor SaaS monitoring webhook with valid signature.",
    is_vpn_or_proxy: false,
    linked_incident_id: null,
    latitude: -33.8688,
    longitude: 151.2093,
  },
  {
    id: "IP-9011",
    ip_address: "35.182.44.19",
    country: "Canada",
    country_code: "CA",
    city: "Toronto",
    isp: "MapleCloud Demo",
    asn: "AS16509",
    reputation_score: 11,
    threat_category: "Corporate VPN",
    severity: "LOW",
    detected_at: "2026-12-28T09:30:00Z",
    analysis_result: "Authorized remote engineering gateway; zero abuse reports.",
    is_vpn_or_proxy: true,
    linked_incident_id: null,
    latitude: 43.6532,
    longitude: -79.3832,
  },
  {
    id: "IP-9012",
    ip_address: "194.36.89.120",
    country: "France",
    country_code: "FR",
    city: "Paris",
    isp: "SeineHost Demo SARL",
    asn: "AS209854",
    reputation_score: 63,
    threat_category: "Automated Port Recon",
    severity: "HIGH",
    detected_at: "2026-12-27T21:14:00Z",
    analysis_result: "Sequential TCP scan covering HTTPS and RDP ports across perimeter subnet.",
    is_vpn_or_proxy: true,
    linked_incident_id: "INC-2043",
    latitude: 48.8566,
    longitude: 2.3522,
  },
];

export const DEMO_EMAIL_RECORDS: DemoEmailRecord[] = [
  {
    id: "EML-401",
    sender: "payroll-verify@c0rp-portal-secure.example",
    reply_to: "urgent-desk@external-mail.example",
    subject: "URGENT: Confirm Direct Deposit Before 5 PM",
    classification: "Phishing",
    spf: "FAIL",
    dkim: "FAIL",
    dmarc: "FAIL",
    suspicious_indicators: [
      "Lookalike domain substituting zero for letter 'o'",
      "SPF, DKIM, and DMARC authentication failed",
      "Urgent deadline pressure language",
      "Link resolves to IP 185.220.101.47",
    ],
    risk_level: "CRITICAL",
    risk_score: 94,
    detected_at: "2026-12-29T09:35:00Z",
    analysis_result: "High-confidence credential phishing message designed to harvest employee SSO passwords. Linked to WKST-FIN-04 browser alert.",
    linked_url: "https://c0rp-portal-secure.example/login-verify",
    linked_incident_id: "INC-2041",
  },
  {
    id: "EML-402",
    sender: "invoices@billing-desk-eu.example",
    reply_to: "wire-change@billing-desk-eu.example",
    subject: "Updated Vendor Bank Details – Invoice #88219",
    classification: "Spoofed Sender",
    spf: "SOFTFAIL",
    dkim: "MISSING",
    dmarc: "FAIL",
    suspicious_indicators: [
      "Reply-To mismatches trusted vendor record",
      "Requests immediate change to bank routing number",
      "Domain registered 3 days prior",
    ],
    risk_level: "HIGH",
    risk_score: 82,
    detected_at: "2026-12-29T08:44:00Z",
    analysis_result: "Probable Business Email Compromise (BEC) attempt targeting accounts payable.",
    linked_url: "https://billing-desk-eu.example/inv/88219",
    linked_incident_id: "INC-2044",
  },
  {
    id: "EML-403",
    sender: "hr-benefits@payroll-updates-now.example",
    reply_to: "no-reply@payroll-updates-now.example",
    subject: "2027 Annual Bonus Slip Ready to Download",
    classification: "Phishing",
    spf: "FAIL",
    dkim: "FAIL",
    dmarc: "NONE",
    suspicious_indicators: [
      "External sender impersonating internal HR team",
      "Shortened link redirecting to 103.145.13.92",
      "Contains embedded HTML login lure",
    ],
    risk_level: "HIGH",
    risk_score: 79,
    detected_at: "2026-12-29T07:55:00Z",
    analysis_result: "Shares redirect hosting with SMS smishing alert SMS-601.",
    linked_url: "https://short.example/bonus27",
    linked_incident_id: "INC-2042",
  },
  {
    id: "EML-404",
    sender: "it-helpdesk@auth-reset-notice.example",
    reply_to: "support@auth-reset-notice.example",
    subject: "Password Expiration Notice – Action Required",
    classification: "Suspicious",
    spf: "SOFTFAIL",
    dkim: "FAIL",
    dmarc: "NONE",
    suspicious_indicators: [
      "Generic greeting without employee name",
      "Mismatched sender authentication policy",
    ],
    risk_level: "MEDIUM",
    risk_score: 58,
    detected_at: "2026-12-28T18:10:00Z",
    analysis_result: "Quarantined for analyst confirmation; no clicks recorded on corporate endpoints.",
    linked_url: "https://auth-reset-notice.example/reset",
    linked_incident_id: null,
  },
  {
    id: "EML-405",
    sender: "courier-hold@parcel-fees.example",
    reply_to: "alerts@parcel-fees.example",
    subject: "Customs Clearance Fee Pending ($2.99)",
    classification: "Suspicious",
    spf: "FAIL",
    dkim: "MISSING",
    dmarc: "FAIL",
    suspicious_indicators: [
      "Low-value payment lure used to capture card numbers",
      "Sender domain unrelated to official carriers",
    ],
    risk_level: "MEDIUM",
    risk_score: 61,
    detected_at: "2026-12-28T14:20:00Z",
    analysis_result: "Blocked by outbound email policy rule.",
    linked_url: "https://parcel-fees.example/pay",
    linked_incident_id: null,
  },
  {
    id: "EML-406",
    sender: "ceo-office@executive-note.example",
    reply_to: "personal-reply@freemail.example",
    subject: "Are you free for a quick wire task?",
    classification: "Spoofed Sender",
    spf: "SOFTFAIL",
    dkim: "MISSING",
    dmarc: "NONE",
    suspicious_indicators: [
      "Display name matches executive leadership",
      "Reply-To points to free webmail address",
    ],
    risk_level: "HIGH",
    risk_score: 77,
    detected_at: "2026-12-28T10:05:00Z",
    analysis_result: "Classic executive impersonation attempt; recipient notified.",
    linked_url: null,
    linked_incident_id: "INC-2044",
  },
  {
    id: "EML-407",
    sender: "security-digest@cloud-vendor.example",
    reply_to: "no-reply@cloud-vendor.example",
    subject: "Weekly Platform Status Digest",
    classification: "Benign",
    spf: "PASS",
    dkim: "PASS",
    dmarc: "PASS",
    suspicious_indicators: [],
    risk_level: "LOW",
    risk_score: 8,
    detected_at: "2026-12-27T08:00:00Z",
    analysis_result: "All sender checks passed; matches known vendor subscription.",
    linked_url: null,
    linked_incident_id: null,
  },
];

export const DEMO_SMS_RECORDS: DemoSmsRecord[] = [
  {
    id: "SMS-601",
    sender: "PAY-ALERT",
    message_content: "Payroll hold: verify your account within 2 hours at https://short.example/bonus27 to avoid delayed salary.",
    detected_patterns: ["Urgency countdown", "Shortened URL", "Impersonates HR/payroll sender"],
    classification: "Smishing",
    risk_level: "HIGH",
    risk_score: 86,
    detected_at: "2026-12-29T08:48:00Z",
    linked_incident_id: "INC-2042",
  },
  {
    id: "SMS-602",
    sender: "+44-7700-900412",
    message_content: "Bank Security: Unusual transfer of $1,420 detected. Call +44-20-7946-0192 immediately to cancel.",
    detected_patterns: ["Fake bank fraud alert", "Callback phone lure", "High-pressure language"],
    classification: "Financial Scam",
    risk_level: "HIGH",
    risk_score: 81,
    detected_at: "2026-12-29T06:15:00Z",
    linked_incident_id: "INC-2044",
  },
  {
    id: "SMS-603",
    sender: "PARCEL-INFO",
    message_content: "Your package could not be delivered due to incomplete address. Update details: http://parcel-fix.example/u9",
    detected_patterns: ["Unencrypted HTTP link", "Generic delivery pretext"],
    classification: "Delivery Lure",
    risk_level: "MEDIUM",
    risk_score: 64,
    detected_at: "2026-12-28T17:30:00Z",
    linked_incident_id: null,
  },
  {
    id: "SMS-604",
    sender: "IT-SUPPORT",
    message_content: "Share the 6-digit login code sent to your phone to complete mandatory MFA migration.",
    detected_patterns: ["OTP harvesting request", "Impersonates internal IT"],
    classification: "Smishing",
    risk_level: "CRITICAL",
    risk_score: 92,
    detected_at: "2026-12-28T15:10:00Z",
    linked_incident_id: "INC-2041",
  },
  {
    id: "SMS-605",
    sender: "TAX-REFUND",
    message_content: "Unclaimed refund of $482.10 awaits confirmation. Submit bank details before midnight.",
    detected_patterns: ["Financial reward lure", "Midnight deadline"],
    classification: "Financial Scam",
    risk_level: "MEDIUM",
    risk_score: 59,
    detected_at: "2026-12-27T19:45:00Z",
    linked_incident_id: null,
  },
  {
    id: "SMS-606",
    sender: "SSO-VERIFY",
    message_content: "Your one-time verification code is 481-920. Do not share this code with anyone.",
    detected_patterns: [],
    classification: "Normal",
    risk_level: "LOW",
    risk_score: 6,
    detected_at: "2026-12-27T10:12:00Z",
    linked_incident_id: null,
  },
];

export const DEMO_CALLER_RECORDS: DemoCallerRecord[] = [
  {
    id: "CAL-701",
    caller_number: "+44 20 7946 ••92",
    carrier: "Virtual VoIP Transit (Demo)",
    region: "London",
    country: "United Kingdom",
    reputation_status: "Impersonation",
    risk_score: 88,
    risk_level: "HIGH",
    risk_assessment: "Multiple employee reports describing caller posing as bank fraud team asking for wire approvals and SMS codes.",
    report_count: 14,
    detected_at: "2026-12-29T06:40:00Z",
    linked_incident_id: "INC-2044",
  },
  {
    id: "CAL-702",
    caller_number: "+1 (800) 555-••41",
    carrier: "Spoofed Toll-Free Gateway",
    region: "New York",
    country: "United States",
    reputation_status: "Reported Scam",
    risk_score: 82,
    risk_level: "HIGH",
    risk_assessment: "Caller claims to be IT Helpdesk requesting remote desktop tool installation during work hours.",
    report_count: 23,
    detected_at: "2026-12-28T16:50:00Z",
    linked_incident_id: "INC-2041",
  },
  {
    id: "CAL-703",
    caller_number: "+91 80 4123 ••80",
    carrier: "SIP Cloud Trunk (Demo)",
    region: "Bengaluru",
    country: "India",
    reputation_status: "Suspicious VoIP",
    risk_score: 62,
    risk_level: "MEDIUM",
    risk_assessment: "Short burst calls to finance extension numbers; possible link to IP-9008 SIP gateway.",
    report_count: 6,
    detected_at: "2026-12-28T14:05:00Z",
    linked_incident_id: "INC-2044",
  },
  {
    id: "CAL-704",
    caller_number: "+65 3158 ••19",
    carrier: "APAC VoIP Demo",
    region: "Singapore",
    country: "Singapore",
    reputation_status: "Reported Scam",
    risk_score: 71,
    risk_level: "HIGH",
    risk_assessment: "Automated robocall claiming courier detention fees requiring immediate card payment.",
    report_count: 11,
    detected_at: "2026-12-27T11:30:00Z",
    linked_incident_id: null,
  },
  {
    id: "CAL-705",
    caller_number: "+1 (415) 555-••08",
    carrier: "Enterprise Carrier (Verified)",
    region: "San Francisco",
    country: "United States",
    reputation_status: "Verified Business",
    risk_score: 5,
    risk_level: "LOW",
    risk_assessment: "Matches registered telecom provider support line with STIR/SHAKEN attestation.",
    report_count: 0,
    detected_at: "2026-12-27T09:10:00Z",
    linked_incident_id: null,
  },
];

export const DEMO_ENDPOINTS: DemoEndpointRecord[] = [
  {
    id: "EP-101",
    device_name: "WKST-FIN-04",
    device_id: "DEV-FIN-004",
    os: "Windows 11 Pro",
    ip_address: "10.20.4.18",
    owner: "Priya Nair",
    department: "Finance",
    status: "Critical",
    last_checkin: "2026-12-29T10:28:00Z",
    security_health: 34,
    vulnerabilities_open: 4,
    vulnerability_status: "Critical Patch Missing",
    risk_score: 89,
    recent_events: [
      { time: "09:42 UTC", title: "Outbound browser connection to flagged IP 185.220.101.47", severity: "CRITICAL" },
      { time: "09:44 UTC", title: "Credential entry warning triggered on lookalike domain", severity: "HIGH" },
      { time: "09:50 UTC", title: "Repeated beacon traffic toward 91.214.124.18", severity: "CRITICAL" },
    ],
    linked_incident_id: "INC-2041",
  },
  {
    id: "EP-102",
    device_name: "SRV-PROD-API-02",
    device_id: "DEV-SRV-002",
    os: "Ubuntu 24.04 LTS",
    ip_address: "10.10.1.24",
    owner: "Platform Ops",
    department: "Infrastructure",
    status: "Warning",
    last_checkin: "2026-12-29T10:29:00Z",
    security_health: 61,
    vulnerabilities_open: 2,
    vulnerability_status: "Critical Patch Missing",
    risk_score: 71,
    recent_events: [
      { time: "08:11 UTC", title: "142 failed SSH attempts from 45.142.212.61", severity: "HIGH" },
      { time: "08:15 UTC", title: "OpenSSH security update pending approval", severity: "HIGH" },
    ],
    linked_incident_id: "INC-2043",
  },
  {
    id: "EP-103",
    device_name: "MBP-EXEC-09",
    device_id: "DEV-EXC-009",
    os: "macOS 15.2",
    ip_address: "10.20.8.91",
    owner: "Daniel Brooks",
    department: "Executive",
    status: "Warning",
    last_checkin: "2026-12-29T10:15:00Z",
    security_health: 68,
    vulnerabilities_open: 1,
    vulnerability_status: "Updates Pending",
    risk_score: 54,
    recent_events: [
      { time: "08:50 UTC", title: "Short-link redirect SMS opened on paired device", severity: "MEDIUM" },
    ],
    linked_incident_id: "INC-2042",
  },
  {
    id: "EP-104",
    device_name: "WKST-HR-11",
    device_id: "DEV-HR-011",
    os: "Windows 11 Pro",
    ip_address: "10.20.5.33",
    owner: "Hannah Chen",
    department: "Human Resources",
    status: "Monitoring",
    last_checkin: "2026-12-29T10:22:00Z",
    security_health: 76,
    vulnerabilities_open: 1,
    vulnerability_status: "Updates Pending",
    risk_score: 41,
    recent_events: [
      { time: "07:56 UTC", title: "Suspicious email attachment blocked before execution", severity: "MEDIUM" },
    ],
    linked_incident_id: "INC-2042",
  },
  {
    id: "EP-105",
    device_name: "SRV-DB-REPL-01",
    device_id: "DEV-SRV-011",
    os: "Ubuntu 24.04 LTS",
    ip_address: "10.10.2.10",
    owner: "Data Engineering",
    department: "Infrastructure",
    status: "Protected",
    last_checkin: "2026-12-29T10:29:00Z",
    security_health: 95,
    vulnerabilities_open: 0,
    vulnerability_status: "Up to Date",
    risk_score: 12,
    recent_events: [
      { time: "04:00 UTC", title: "Daily compliance and encryption check passed", severity: "LOW" },
    ],
    linked_incident_id: null,
  },
  {
    id: "EP-106",
    device_name: "MBP-DEV-22",
    device_id: "DEV-ENG-022",
    os: "macOS 15.2",
    ip_address: "10.20.6.44",
    owner: "Lucas Patel",
    department: "Engineering",
    status: "Protected",
    last_checkin: "2026-12-29T10:26:00Z",
    security_health: 92,
    vulnerabilities_open: 0,
    vulnerability_status: "Up to Date",
    risk_score: 16,
    recent_events: [
      { time: "06:30 UTC", title: "Disk encryption and firewall verified", severity: "LOW" },
    ],
    linked_incident_id: null,
  },
  {
    id: "EP-107",
    device_name: "WKST-OPS-07",
    device_id: "DEV-OPS-007",
    os: "Windows 11 Pro",
    ip_address: "10.20.3.71",
    owner: "Maya Singh",
    department: "Operations",
    status: "Offline",
    last_checkin: "2026-12-27T18:14:00Z",
    security_health: 58,
    vulnerabilities_open: 2,
    vulnerability_status: "Unreachable",
    risk_score: 48,
    recent_events: [
      { time: "2 days ago", title: "Endpoint missed scheduled heartbeat check", severity: "MEDIUM" },
    ],
    linked_incident_id: null,
  },
  {
    id: "EP-108",
    device_name: "WKST-SEC-01",
    device_id: "DEV-SEC-001",
    os: "Ubuntu 24.04 LTS",
    ip_address: "10.20.1.5",
    owner: "SOC Team",
    department: "Security",
    status: "Protected",
    last_checkin: "2026-12-29T10:30:00Z",
    security_health: 98,
    vulnerabilities_open: 0,
    vulnerability_status: "Up to Date",
    risk_score: 8,
    recent_events: [
      { time: "10:00 UTC", title: "Agent policy synced successfully", severity: "LOW" },
    ],
    linked_incident_id: null,
  },
];

export const DEMO_INCIDENTS: DemoIncidentRecord[] = [
  {
    id: "INC-2041",
    title: "Finance Credential Phishing & Workstation Alert",
    event_source: "Email · IP · Endpoint",
    severity: "CRITICAL",
    status: "INVESTIGATING",
    detected_at: "2026-12-29T09:42:00Z",
    summary: "A spoofed payroll email (EML-401) contained a link resolving to flagged IP 185.220.101.47. Shortly after, finance workstation WKST-FIN-04 reported an outbound connection to the same address and follow-on beacon activity.",
    associated_indicators: [
      { type: "Email", value: "payroll-verify@c0rp-portal-secure.example", channel: "Email Security" },
      { type: "URL", value: "https://c0rp-portal-secure.example/login-verify", channel: "Website Analysis" },
      { type: "IP", value: "185.220.101.47", channel: "IP Intelligence" },
      { type: "Endpoint", value: "WKST-FIN-04 (DEV-FIN-004)", channel: "Endpoint Security" },
      { type: "SMS", value: "IT-SUPPORT OTP lure (SMS-604)", channel: "SMS Intelligence" },
    ],
    evidence: [
      { source: "EML-401 → IP-9001", detail: "Email login link resolves directly to 185.220.101.47.", relation: "CONFIRMED" },
      { source: "IP-9001 → WKST-FIN-04", detail: "Endpoint telemetry logged outbound HTTPS connection 7 minutes after email delivery.", relation: "CONFIRMED" },
      { source: "SMS-604 → INC-2041", detail: "Timing overlaps with MFA OTP lure sent to department devices; shared campaign not yet confirmed.", relation: "POSSIBLE_ASSOCIATION" },
    ],
    timeline: [
      { time: "09:35 UTC", event: "Phishing email EML-401 flagged for failed SPF/DKIM/DMARC.", actor: "Email Analyzer" },
      { time: "09:42 UTC", event: "WKST-FIN-04 contacted 185.220.101.47.", actor: "Endpoint Agent" },
      { time: "09:46 UTC", event: "Correlation engine grouped Email, IP, and Endpoint records.", actor: "CyberCraK Correlation" },
      { time: "09:52 UTC", event: "Analyst initiated password reset and containment review.", actor: "SOC Analyst" },
    ],
    notes: [
      "Synthetic training incident demonstrating cross-channel phishing detection.",
      "Recommended action: reset SSO credentials for affected user before restoring access.",
    ],
    recommended_response: [
      "Temporarily isolate WKST-FIN-04 from corporate network until scanned.",
      "Reset SSO password and revoke active sessions for Priya Nair.",
      "Block domain c0rp-portal-secure.example and IP 185.220.101.47 at perimeter firewall.",
      "Alert finance staff not to share one-time login codes over SMS or phone.",
    ],
  },
  {
    id: "INC-2045",
    title: "Recurring Outbound Beacon from Finance Subnet",
    event_source: "IP · Endpoint",
    severity: "CRITICAL",
    status: "OPEN",
    detected_at: "2026-12-29T09:18:00Z",
    summary: "Repeated 15-minute outbound HTTPS callbacks detected from WKST-FIN-04 to Amsterdam VPS IP 91.214.124.18.",
    associated_indicators: [
      { type: "IP", value: "91.214.124.18", channel: "IP Intelligence" },
      { type: "Endpoint", value: "WKST-FIN-04", channel: "Endpoint Security" },
    ],
    evidence: [
      { source: "IP-9002", detail: "Destination flagged as suspicious VPS beacon endpoint.", relation: "CONFIRMED" },
    ],
    timeline: [
      { time: "09:18 UTC", event: "First anomalous outbound callback recorded.", actor: "Network Monitor" },
      { time: "09:33 UTC", event: "Second periodic beacon confirmed; severity elevated.", actor: "Endpoint Agent" },
    ],
    notes: ["Check whether this beacon shares a root cause with INC-2041."],
    recommended_response: [
      "Capture process list and active socket details on WKST-FIN-04.",
      "Block outbound traffic to 91.214.124.18.",
    ],
  },
  {
    id: "INC-2042",
    title: "Coordinated Payroll Bonus Smishing Wave",
    event_source: "SMS · Email",
    severity: "HIGH",
    status: "INVESTIGATING",
    detected_at: "2026-12-29T08:50:00Z",
    summary: "Both SMS-601 and email EML-403 push the same shortened redirect URL pointing to Singapore host 103.145.13.92.",
    associated_indicators: [
      { type: "SMS", value: "PAY-ALERT (SMS-601)", channel: "SMS Intelligence" },
      { type: "Email", value: "hr-benefits@payroll-updates-now.example", channel: "Email Security" },
      { type: "IP", value: "103.145.13.92", channel: "IP Intelligence" },
    ],
    evidence: [
      { source: "SMS-601 → EML-403", detail: "Exact match on shortened URL https://short.example/bonus27.", relation: "CONFIRMED" },
      { source: "URL → IP-9003", detail: "Redirect resolves to 103.145.13.92.", relation: "CONFIRMED" },
    ],
    timeline: [
      { time: "07:55 UTC", event: "EML-403 quarantined by email scanner.", actor: "Email Analyzer" },
      { time: "08:48 UTC", event: "Matching SMS-601 reported by employee.", actor: "SMS Module" },
    ],
    notes: ["Send company-wide reminder about official payroll portal URL."],
    recommended_response: [
      "Block short-link redirect destination in DNS filter.",
      "Audit sign-ins for HR and Executive accounts during the last 24 hours.",
    ],
  },
  {
    id: "INC-2043",
    title: "External SSH Brute-Force & Pending OpenSSH Patch",
    event_source: "IP · Endpoint",
    severity: "HIGH",
    status: "OPEN",
    detected_at: "2026-12-29T08:11:00Z",
    summary: "SRV-PROD-API-02 received 142 failed SSH logins from 45.142.212.61 while awaiting an approved OpenSSH security update.",
    associated_indicators: [
      { type: "IP", value: "45.142.212.61", channel: "IP Intelligence" },
      { type: "IP", value: "194.36.89.120", channel: "IP Intelligence" },
      { type: "Endpoint", value: "SRV-PROD-API-02", channel: "Endpoint Security" },
    ],
    evidence: [
      { source: "IP-9004 → SRV-PROD-API-02", detail: "142 failed auth attempts logged on TCP/22.", relation: "CONFIRMED" },
      { source: "IP-9012", detail: "Earlier perimeter scan from France overlaps window; separate actor possible.", relation: "POSSIBLE_ASSOCIATION" },
    ],
    timeline: [
      { time: "08:11 UTC", event: "Brute-force threshold exceeded.", actor: "Endpoint Monitor" },
      { time: "08:15 UTC", event: "OpenSSH patch queued for change window.", actor: "Vulnerability Manager" },
    ],
    notes: ["Restrict SSH ingress to corporate bastion IP only."],
    recommended_response: [
      "Approve and apply pending OpenSSH update during maintenance window.",
      "Disable direct password-based SSH authentication.",
    ],
  },
  {
    id: "INC-2044",
    title: "Impersonation Call & Vendor Wire-Change Attempt",
    event_source: "Caller · Email · SMS",
    severity: "HIGH",
    status: "CONTAINED",
    detected_at: "2026-12-29T06:40:00Z",
    summary: "Suspected social-engineering attempt combining a bank impersonation call (CAL-701), fraud alert SMS (SMS-602), and spoofed vendor invoice email (EML-402).",
    associated_indicators: [
      { type: "Caller", value: "+44 20 7946 ••92", channel: "Caller Intelligence" },
      { type: "SMS", value: "+44-7700-900412", channel: "SMS Intelligence" },
      { type: "Email", value: "invoices@billing-desk-eu.example", channel: "Email Security" },
    ],
    evidence: [
      { source: "SMS-602 → CAL-701", detail: "Text message instructs recipient to call the exact number flagged in CAL-701.", relation: "CONFIRMED" },
      { source: "EML-402", detail: "Similar financial urgency theme; direct link not yet proven.", relation: "POSSIBLE_ASSOCIATION" },
    ],
    timeline: [
      { time: "06:15 UTC", event: "SMS-602 flagged for fake transfer alert.", actor: "SMS Module" },
      { time: "06:40 UTC", event: "Caller reported by recipient and matched.", actor: "Caller Module" },
      { time: "09:05 UTC", event: "No wire transfers approved; incident contained.", actor: "Finance Ops" },
    ],
    notes: ["Vendor contacted out-of-band; confirmed bank details did NOT change."],
    recommended_response: [
      "Require secondary voice verification using known directory phone numbers for bank changes.",
      "Add flagged number to corporate call-blocking list.",
    ],
  },
  {
    id: "INC-2046",
    title: "Routine Workstations Compliance Check Cleared",
    event_source: "Endpoint",
    severity: "LOW",
    status: "RESOLVED",
    detected_at: "2026-12-28T09:00:00Z",
    summary: "Weekly automated check verified encryption and firewall compliance on database and engineering hosts.",
    associated_indicators: [
      { type: "Endpoint", value: "SRV-DB-REPL-01", channel: "Endpoint Security" },
      { type: "Endpoint", value: "MBP-DEV-22", channel: "Endpoint Security" },
    ],
    evidence: [
      { source: "Compliance Scan", detail: "All security policy checks passed.", relation: "CONFIRMED" },
    ],
    timeline: [
      { time: "09:00 UTC", event: "Automated policy check passed.", actor: "Compliance Engine" },
    ],
    notes: ["No action required."],
    recommended_response: ["Continue regular scheduled checks."],
  },
];

export const DEMO_CORRELATIONS: DemoCorrelationChain[] = [
  {
    id: "CORR-01",
    incident_id: "INC-2041",
    title: "Phishing Email → Malicious URL → Endpoint Alert",
    confidence: 92,
    risk_level: "CRITICAL",
    summary: "Multiple independent records share the same phishing domain and IP address, giving strong evidence of a coordinated credential-theft attempt targeting Finance.",
    steps: [
      {
        step: 1,
        channel: "Email Security",
        label: "Suspicious email indicator detected",
        indicator: "EML-401 · payroll-verify@c0rp-portal-secure.example",
        detail: "SPF, DKIM, and DMARC failed; sender mimics corporate payroll portal.",
        timestamp: "09:35 UTC",
        relation: "CONFIRMED",
      },
      {
        step: 2,
        channel: "Website & IP Intelligence",
        label: "Related suspicious URL & host identified",
        indicator: "IP-9001 · 185.220.101.47 (Germany)",
        detail: "Login link resolves directly to a high-risk relay host flagged for credential phishing.",
        timestamp: "09:37 UTC",
        relation: "CONFIRMED",
      },
      {
        step: 3,
        channel: "Endpoint Security",
        label: "Authorized endpoint reports security alert",
        indicator: "WKST-FIN-04 (DEV-FIN-004)",
        detail: "Workstation logged an outbound connection to 185.220.101.47 seven minutes after delivery.",
        timestamp: "09:42 UTC",
        relation: "CONFIRMED",
      },
      {
        step: 4,
        channel: "SMS Intelligence",
        label: "Overlapping OTP lure observed",
        indicator: "SMS-604 · IT-SUPPORT",
        detail: "Similar timing and target department, though shared sender infrastructure is unconfirmed.",
        timestamp: "09:44 UTC",
        relation: "POSSIBLE_ASSOCIATION",
      },
      {
        step: 5,
        channel: "CyberCraK Correlation Engine",
        label: "Unified incident created for investigation",
        indicator: "INC-2041",
        detail: "Grouped evidence attached with recommended containment actions for the analyst.",
        timestamp: "09:46 UTC",
        relation: "CONFIRMED",
      },
    ],
    caveat: "Confirmed matches share exact domains, URLs, or IP addresses. Possible associations are highlighted separately because timing overlap alone does not prove the same attacker.",
    recommended_next_steps: [
      "Isolate WKST-FIN-04 and reset affected SSO credentials.",
      "Block 185.220.101.47 and c0rp-portal-secure.example.",
      "Verify whether any employees responded to SMS-604.",
    ],
  },
  {
    id: "CORR-02",
    incident_id: "INC-2042",
    title: "Cross-Channel Payroll Bonus Lure (SMS + Email)",
    confidence: 88,
    risk_level: "HIGH",
    summary: "An employee text message and an external email both deliver the identical shortened URL pointing to Singapore host 103.145.13.92.",
    steps: [
      {
        step: 1,
        channel: "Email Security",
        label: "Bonus lure email quarantined",
        indicator: "EML-403 · hr-benefits@payroll-updates-now.example",
        detail: "External sender spoofing HR with shortened bonus download link.",
        timestamp: "07:55 UTC",
        relation: "CONFIRMED",
      },
      {
        step: 2,
        channel: "SMS Intelligence",
        label: "Matching shortened link in SMS",
        indicator: "SMS-601 · https://short.example/bonus27",
        detail: "Exact URL match delivered to employee phones less than an hour later.",
        timestamp: "08:48 UTC",
        relation: "CONFIRMED",
      },
      {
        step: 3,
        channel: "IP Intelligence",
        label: "Redirect resolves to flagged host",
        indicator: "IP-9003 · 103.145.13.92 (Singapore)",
        detail: "Shared redirect infrastructure confirmed for both channels.",
        timestamp: "08:50 UTC",
        relation: "CONFIRMED",
      },
    ],
    caveat: "URL match is verified. Individual clicks on personal mobile devices outside endpoint monitoring are not visible.",
    recommended_next_steps: [
      "Block the shortened link destination in corporate DNS.",
      "Notify employees of the legitimate payroll portal address.",
    ],
  },
  {
    id: "CORR-03",
    incident_id: "INC-2044",
    title: "Callback Vishing + Fake Bank Alert SMS",
    confidence: 76,
    risk_level: "HIGH",
    summary: "Text message SMS-602 explicitly asks recipients to call the phone number reported for bank impersonation in CAL-701.",
    steps: [
      {
        step: 1,
        channel: "SMS Intelligence",
        label: "Fake bank transfer alert received",
        indicator: "SMS-602 · +44-7700-900412",
        detail: "Claims an unauthorized $1,420 transfer occurred and urges immediate callback.",
        timestamp: "06:15 UTC",
        relation: "CONFIRMED",
      },
      {
        step: 2,
        channel: "Caller Intelligence",
        label: "Callback number reported by users",
        indicator: "CAL-701 · +44 20 7946 ••92",
        detail: "14 reports describing callers impersonating bank security staff.",
        timestamp: "06:40 UTC",
        relation: "CONFIRMED",
      },
      {
        step: 3,
        channel: "Email Security",
        label: "Vendor wire-change email in same week",
        indicator: "EML-402 · billing-desk-eu.example",
        detail: "Financial fraud theme matches; no direct shared sender or phone evidence yet.",
        timestamp: "08:44 UTC",
        relation: "POSSIBLE_ASSOCIATION",
      },
    ],
    caveat: "SMS-to-caller match is confirmed. Link to EML-402 is labeled as a possible association only.",
    recommended_next_steps: [
      "Block flagged callback number and verify bank requests via official directory numbers.",
      "Keep accounts payable dual-approval controls enabled.",
    ],
  },
];

export const DEMO_RECENT_EVENTS: DemoSecurityEvent[] = [
  {
    id: "EVT-1001",
    timestamp: "2026-12-29T09:50:00Z",
    source: "Endpoint Security",
    title: "Periodic outbound beacon from WKST-FIN-04",
    indicator: "91.214.124.18",
    severity: "CRITICAL",
    status: "Open",
    linked_route: "/esm/monitoring",
    linked_incident_id: "INC-2045",
  },
  {
    id: "EVT-1002",
    timestamp: "2026-12-29T09:42:00Z",
    source: "IP Intelligence",
    title: "Connection to flagged credential phishing IP",
    indicator: "185.220.101.47",
    severity: "CRITICAL",
    status: "Investigating",
    linked_route: "/ip",
    linked_incident_id: "INC-2041",
  },
  {
    id: "EVT-1003",
    timestamp: "2026-12-29T09:35:00Z",
    source: "Email Security",
    title: "Spoofed payroll email failed SPF/DKIM/DMARC",
    indicator: "payroll-verify@c0rp-portal-secure.example",
    severity: "CRITICAL",
    status: "Investigating",
    linked_route: "/email",
    linked_incident_id: "INC-2041",
  },
  {
    id: "EVT-1004",
    timestamp: "2026-12-29T08:48:00Z",
    source: "SMS Intelligence",
    title: "Payroll hold smishing message with short link",
    indicator: "PAY-ALERT",
    severity: "HIGH",
    status: "Investigating",
    linked_route: "/sms",
    linked_incident_id: "INC-2042",
  },
  {
    id: "EVT-1005",
    timestamp: "2026-12-29T08:11:00Z",
    source: "Endpoint Security",
    title: "142 failed SSH logins targeting SRV-PROD-API-02",
    indicator: "45.142.212.61",
    severity: "HIGH",
    status: "Open",
    linked_route: "/esm/threats",
    linked_incident_id: "INC-2043",
  },
  {
    id: "EVT-1006",
    timestamp: "2026-12-29T06:40:00Z",
    source: "Caller Intelligence",
    title: "Bank impersonation caller matched SMS lure",
    indicator: "+44 20 7946 ••92",
    severity: "HIGH",
    status: "Contained",
    linked_route: "/callers",
    linked_incident_id: "INC-2044",
  },
  {
    id: "EVT-1007",
    timestamp: "2026-12-28T18:10:00Z",
    source: "Email Security",
    title: "Generic password expiration lure quarantined",
    indicator: "it-helpdesk@auth-reset-notice.example",
    severity: "MEDIUM",
    status: "Resolved",
    linked_route: "/email",
    linked_incident_id: null,
  },
  {
    id: "EVT-1008",
    timestamp: "2026-12-28T11:02:00Z",
    source: "IP Intelligence",
    title: "Verified SaaS webhook traffic allowed",
    indicator: "13.236.91.104",
    severity: "LOW",
    status: "Resolved",
    linked_route: "/ip",
    linked_incident_id: null,
  },
];

export const DEMO_ANALYTICS: DemoAnalyticsBundle = {
  activity_trend: [
    { date: "Dec 16", total: 18, high_risk: 4, incidents: 1, endpoints: 6 },
    { date: "Dec 17", total: 22, high_risk: 5, incidents: 1, endpoints: 7 },
    { date: "Dec 18", total: 19, high_risk: 3, incidents: 0, endpoints: 6 },
    { date: "Dec 19", total: 27, high_risk: 7, incidents: 2, endpoints: 8 },
    { date: "Dec 20", total: 24, high_risk: 5, incidents: 1, endpoints: 7 },
    { date: "Dec 21", total: 16, high_risk: 2, incidents: 0, endpoints: 5 },
    { date: "Dec 22", total: 21, high_risk: 4, incidents: 1, endpoints: 6 },
    { date: "Dec 23", total: 29, high_risk: 8, incidents: 2, endpoints: 8 },
    { date: "Dec 24", total: 25, high_risk: 6, incidents: 1, endpoints: 7 },
    { date: "Dec 25", total: 14, high_risk: 2, incidents: 0, endpoints: 4 },
    { date: "Dec 26", total: 23, high_risk: 5, incidents: 1, endpoints: 7 },
    { date: "Dec 27", total: 31, high_risk: 9, incidents: 2, endpoints: 9 },
    { date: "Dec 28", total: 34, high_risk: 11, incidents: 2, endpoints: 10 },
    { date: "Dec 29", total: 42, high_risk: 14, incidents: 4, endpoints: 12 },
  ],
  category_distribution: [
    { category: "IP Intel", count: 12 },
    { category: "Email", count: 7 },
    { category: "Endpoint", count: 8 },
    { category: "SMS", count: 6 },
    { category: "Caller", count: 5 },
  ],
  severity_distribution: [
    { name: "Critical", count: 5, color: "#ef4444" },
    { name: "High", count: 11, color: "#f97316" },
    { name: "Medium", count: 13, color: "#f59e0b" },
    { name: "Low", count: 9, color: "#10b981" },
  ],
  endpoint_health_summary: [
    { status: "Protected", count: 3, color: "#10b981" },
    { status: "Monitoring", count: 1, color: "#06b6d4" },
    { status: "Warning", count: 2, color: "#f59e0b" },
    { status: "Critical", count: 1, color: "#ef4444" },
    { status: "Offline", count: 1, color: "#64748b" },
  ],
  country_activity: [
    { country: "Germany", events: 9, high_risk: 4 },
    { country: "Netherlands", events: 7, high_risk: 3 },
    { country: "United Kingdom", events: 8, high_risk: 3 },
    { country: "United States", events: 11, high_risk: 2 },
    { country: "Singapore", events: 6, high_risk: 2 },
    { country: "India", events: 5, high_risk: 1 },
    { country: "France", events: 4, high_risk: 2 },
  ],
  module_activity: [
    { module: "IP Intelligence", checks: 148, alerts: 19 },
    { module: "Email Security", checks: 112, alerts: 14 },
    { module: "Endpoint Security", checks: 340, alerts: 16 },
    { module: "SMS Intelligence", checks: 64, alerts: 9 },
    { module: "Caller Intelligence", checks: 42, alerts: 7 },
    { module: "Threat Correlation", checks: 38, alerts: 3 },
  ],
};

export function getDemoDashboardMetrics() {
  const activeIncidents = DEMO_INCIDENTS.filter((i) => i.status !== "RESOLVED").length;
  const highRiskEvents = DEMO_RECENT_EVENTS.filter((e) =>
    ["CRITICAL", "HIGH"].includes(e.severity),
  ).length;
  return {
    total_events: DEMO_IP_RECORDS.length + DEMO_EMAIL_RECORDS.length + DEMO_SMS_RECORDS.length + DEMO_CALLER_RECORDS.length,
    high_risk_events: highRiskEvents,
    active_incidents: activeIncidents,
    monitored_endpoints: DEMO_ENDPOINTS.length,
    endpoints_critical: DEMO_ENDPOINTS.filter((e) => e.status === "Critical").length,
    endpoints_protected: DEMO_ENDPOINTS.filter((e) => e.status === "Protected").length,
    connected_integrations: 0,
    total_integrations: 6,
  };
}
