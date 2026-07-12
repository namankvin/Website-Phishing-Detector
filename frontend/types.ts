export type Verdict =
  | "safe"
  | "low_risk"
  | "suspicious"
  | "dangerous"
  | "critical"
  | "unknown";

export interface Reason {
  code: string;
  severity: string;
  category: string;
  title: string;
  description: string;
  score_contribution: number;
  evidence: Record<string, unknown>;
}

export interface ProviderResult {
  status: string;
  checked: boolean;
  malicious_match: boolean;
  threat_types: string[];
  cache_hit: boolean;
}

export interface ScanResponse {
  url: string;
  normalized_url: string;
  final_url: string;
  score: number;
  verdict: Verdict;
  malicious: boolean;
  summary: string;
  reasons: Reason[];
  signals: Record<string, unknown>;
  score_breakdown: Record<string, number>;
  redirect_chain: string[];
  providers: { google_safe_browsing?: ProviderResult };
  ml: { available: boolean; model_name?: string; reason?: string };
  scan_status: string;
  partial_scan: boolean;
  limitations: string[];
  scan_time_ms: number;
  scanned_at: string;
}

