import {
  Activity,
  BarChart3,
  Bot,
  Bug,
  Building2,
  ClipboardCheck,
  Clock,
  FileSearch,
  Fingerprint,
  Gauge,
  Globe,
  Globe2,
  Laptop,
  LayoutDashboard,
  MailWarning,
  Network,
  PhoneCall,
  Radar,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Smartphone,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  badge?: string;
}

export interface NavSection {
  label: string;
  items: NavItem[];
}

export const navSections: NavSection[] = [
  {
    label: "Overview",
    items: [
      { to: "/", label: "Command Centre", icon: LayoutDashboard },
      { to: "/globe", label: "3D Threat Globe", icon: Globe2 },
    ],
  },
  {
    label: "Endpoint Security",
    items: [
      { to: "/esm", label: "Endpoint Overview", icon: ShieldCheck },
      { to: "/esm/inventory", label: "Device Inventory", icon: Laptop },
      { to: "/esm/monitoring", label: "Live Monitoring", icon: Activity },
      { to: "/esm/threats", label: "Threat Detection", icon: Radar },
      { to: "/esm/risk", label: "Risk Assessment", icon: Gauge },
      { to: "/esm/vulnerabilities", label: "Vulnerability Management", icon: Bug },
      { to: "/esm/compliance", label: "Compliance Center", icon: ClipboardCheck },
      { to: "/esm/incidents", label: "Incident Response", icon: Siren },
      { to: "/esm/timeline", label: "Forensic Timeline", icon: Clock },
      { to: "/esm/assistant", label: "AI Security Assistant", icon: Bot },
    ],
  },
  {
    label: "Intelligence",
    items: [
      { to: "/behaviour", label: "Behaviour Analysis", icon: Fingerprint },
      { to: "/graph", label: "KinesisGraph", icon: Network },
      { to: "/callers", label: "Caller Intelligence", icon: PhoneCall },
      { to: "/email", label: "Email Intelligence", icon: MailWarning },
      { to: "/websites", label: "Website Intelligence", icon: Globe },
      { to: "/ip", label: "IP Intelligence", icon: Server },
      { to: "/devices", label: "Device Intelligence", icon: Smartphone },
    ],
  },
  {
    label: "Investigation",
    items: [
      { to: "/investigations", label: "Threat Investigations", icon: FileSearch },
      { to: "/alerts", label: "Alerts & Incidents", icon: ShieldAlert, badge: "12" },
      { to: "/organisations", label: "Organisation Registry", icon: Building2 },
    ],
  },
  {
    label: "System",
    items: [
      { to: "/reports", label: "Reports & Analytics", icon: BarChart3 },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

export const routeMeta: Record<string, { title: string; section: string }> = {
  "/": { title: "Command Centre", section: "Overview" },
  "/globe": { title: "3D Threat Globe", section: "Overview" },
  "/esm": { title: "Endpoint Overview", section: "Endpoint Security" },
  "/esm/inventory": { title: "Device Inventory", section: "Endpoint Security" },
  "/esm/monitoring": { title: "Live Monitoring", section: "Endpoint Security" },
  "/esm/threats": { title: "Threat Detection", section: "Endpoint Security" },
  "/esm/risk": { title: "Risk Assessment", section: "Endpoint Security" },
  "/esm/vulnerabilities": { title: "Vulnerability Management", section: "Endpoint Security" },
  "/esm/compliance": { title: "Compliance Center", section: "Endpoint Security" },
  "/esm/incidents": { title: "Incident Response", section: "Endpoint Security" },
  "/esm/timeline": { title: "Forensic Timeline", section: "Endpoint Security" },
  "/esm/assistant": { title: "AI Security Assistant", section: "Endpoint Security" },
  "/behaviour": { title: "Behaviour Analysis", section: "Intelligence" },
  "/graph": { title: "KinesisGraph", section: "Intelligence" },
  "/callers": { title: "Caller Intelligence", section: "Intelligence" },
  "/email": { title: "Email Intelligence", section: "Intelligence" },
  "/websites": { title: "Website Intelligence", section: "Intelligence" },
  "/ip": { title: "IP Intelligence", section: "Intelligence" },
  "/devices": { title: "Device Intelligence", section: "Intelligence" },
  "/investigations": { title: "Threat Investigations", section: "Investigation" },
  "/alerts": { title: "Alerts & Incidents", section: "Investigation" },
  "/organisations": { title: "Organisation Registry", section: "Investigation" },
  "/reports": { title: "Reports & Analytics", section: "System" },
  "/settings": { title: "Settings", section: "System" },
};

export const flatNav = navSections.flatMap((s) => s.items);
