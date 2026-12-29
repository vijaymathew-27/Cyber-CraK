import { buildAuthHeaders } from "./authApi";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";

export interface CallerReputation {
  phone_number: string;
  is_valid: boolean;
  caller_name: string | null;
  category: string;
  risk_score: number;
  risk_level: string;
  report_count: number;
  provider: string;
  is_demo: boolean;
  warning_message: string | null;
  reasons: string[];
}

export async function analyzeCaller(
  phone_number: string,
  active_call_during_payment: boolean
): Promise<CallerReputation> {
  const res = await fetch(`${API_BASE}/caller/analyze`, {
    method: "POST",
    credentials: "include",
    headers: buildAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ phone_number, active_call_during_payment }),
  });
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    throw new Error(d?.detail || `Caller analysis failed (${res.status})`);
  }
  return res.json() as Promise<CallerReputation>;
}

export async function reportCaller(
  phone_number: string,
  category: string,
  description: string
) {
  const res = await fetch(`${API_BASE}/caller/report`, {
    method: "POST",
    credentials: "include",
    headers: buildAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ phone_number, category, description }),
  });
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    throw new Error(d?.detail || `Failed to submit report (${res.status})`);
  }
  return res.json();
}
