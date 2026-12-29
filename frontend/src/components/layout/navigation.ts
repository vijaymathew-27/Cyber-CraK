import type { LucideIcon } from "lucide-react";
import {
  Activity,
  BarChart3,
  Bot,
  Bug,
  ClipboardCheck,
  Clock,
  FileBarChart2,
  GitCompareArrows,
  Globe2,
  HelpCircle,
  Laptop,
  LayoutDashboard,
  MailWarning,
  MessageSquareWarning,
  PhoneIncoming,
  Plug,
  Radar,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Sparkles,
  Users,
  Wrench,
} from "lucide-react";
import type { ModuleKey } from "../../services/authApi";

export interface NavLeafItem {
  label: string;
  to: string;
  icon: LucideIcon;
  module?: ModuleKey;
  description?: string;
}

export interface NavGroupItem {
  id: string;
  label: string;
  icon: LucideIcon;
  module?: ModuleKey;
  children: NavLeafItem[];
}

export type NavEntry =
  | ({ kind: "link" } & NavLeafItem)
  | ({ kind: "group" } & NavGroupItem);

export const PRIMARY_NAV: NavEntry[] = [
  {
    kind: "link",
    label: "Overview",
    to: "/",
    icon: LayoutDashboard,
    description: "Your personalized security overview, key metrics, and active incidents.",
  },
  {
    kind: "group",
    id: "threat-intel",
    label: "Threat Intelligence",
    icon: Radar,
    children: [
      {
        label: "IP Intelligence",
        to: "/ip",
        icon: Activity,
        module: "ip_intel",
        description: "Checks whether an internet address has been associated with suspicious activity.",
      },
      {
        label: "Email Security",
        to: "/email",
        icon: MailWarning,
        module: "email_security",
        description: "Analyzes emails for phishing links, spoofed senders, and authentication failures.",
      },
      {
        label: "SMS Intelligence",
        to: "/sms",
        icon: MessageSquareWarning,
        module: "sms_intel",
        description: "Identifies scam text messages, fake bank alerts, and suspicious short links.",
      },
      {
        label: "Caller Intelligence",
        to: "/callers",
        icon: PhoneIncoming,
        module: "caller_intel",
        description: "Reviews phone number reputation and reported impersonation calls.",
      },
      {
        label: "Threat Correlation",
        to: "/threat-correlation",
        icon: GitCompareArrows,
        module: "threat_correlation",
        description: "Connects related security alerts to help investigators understand a larger incident.",
      },
    ],
  },
  {
    kind: "group",
    id: "endpoint-security",
    label: "Endpoint Security",
    icon: Laptop,
    module: "endpoint_security",
    children: [
      { label: "Endpoint Overview", to: "/esm", icon: ShieldCheck, module: "endpoint_security" },
      { label: "Device Inventory", to: "/esm/inventory", icon: Server, module: "endpoint_security" },
      { label: "Endpoint Monitoring", to: "/esm/monitoring", icon: Activity, module: "endpoint_security" },
      { label: "Risk Assessment", to: "/esm/risk", icon: Sparkles, module: "endpoint_security" },
      { label: "Vulnerability Management", to: "/esm/vulnerabilities", icon: Bug, module: "endpoint_security" },
      { label: "Patch Management", to: "/esm/patches", icon: Wrench, module: "endpoint_security" },
      { label: "Compliance Monitoring", to: "/esm/compliance", icon: ClipboardCheck, module: "endpoint_security" },
      { label: "Incident Management", to: "/esm/incidents", icon: Siren, module: "endpoint_security" },
      { label: "Forensic Timeline", to: "/esm/timeline", icon: Clock, module: "endpoint_security" },
      { label: "AI Security Assistant", to: "/esm/assistant", icon: Bot, module: "endpoint_security" },
    ],
  },
  {
    kind: "link",
    label: "Global Threat Globe",
    to: "/globe",
    icon: Globe2,
    module: "globe",
    description: "Interactive 3D map showing threat locations from the active data mode.",
  },
  {
    kind: "link",
    label: "Incident Management",
    to: "/incidents",
    icon: ShieldAlert,
    module: "incidents",
    description: "Provides a place to investigate and track security problems.",
  },
  {
    kind: "link",
    label: "Analytics",
    to: "/analytics",
    icon: BarChart3,
    description: "Visualizes threat trends, severity breakdowns, and module activity.",
  },
  {
    kind: "link",
    label: "Reports",
    to: "/reports",
    icon: FileBarChart2,
    module: "reports",
    description: "Generates factual security summaries from the selected data mode.",
  },
  {
    kind: "link",
    label: "Integrations",
    to: "/integrations",
    icon: Plug,
    module: "settings",
    description: "Shows connection status for external APIs and monitoring sources.",
  },
  {
    kind: "link",
    label: "User Management",
    to: "/admin/users",
    icon: Users,
    module: "user_management",
    description: "Manage accounts, roles, permissions, and access requests.",
  },
  {
    kind: "link",
    label: "Settings",
    to: "/settings",
    icon: Settings,
    module: "settings",
    description: "Configure appearance, notifications, and account preferences.",
  },
  {
    kind: "link",
    label: "Help & Support",
    to: "/help",
    icon: HelpCircle,
    description: "Plain-English guides, risk score explanations, and tour replay.",
  },
];

export interface SearchableRoute {
  label: string;
  to: string;
  group: string;
  module?: ModuleKey;
}

export const SEARCHABLE_ROUTES: SearchableRoute[] = [
  ...PRIMARY_NAV.flatMap((item): SearchableRoute[] =>
    item.kind === "link"
      ? [{ label: item.label, to: item.to, group: "Navigation", module: item.module }]
      : item.children.map((c) => ({
          label: c.label,
          to: c.to,
          group: item.label,
          module: c.module,
        })),
  ),
  { label: "Website & URL Analysis", to: "/websites", group: "More Tools", module: "email_security" },
  { label: "Device Analysis", to: "/devices", group: "More Tools", module: "endpoint_security" },
  { label: "Global 2D Map", to: "/map", group: "More Tools", module: "globe" },
  { label: "Payment Behaviour", to: "/behaviour", group: "More Tools", module: "threat_correlation" },
  { label: "Kinesis Fraud Graph", to: "/graph", group: "More Tools", module: "threat_correlation" },
  { label: "Investigations", to: "/investigations", group: "More Tools", module: "incidents" },
];
