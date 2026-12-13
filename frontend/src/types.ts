export type Role = "employee" | "hr" | "finance" | "admin";
export type Action = "allow" | "redact" | "review" | "block";

export interface LoginResponse {
  access_token: string;
  token_type: string;
  username: string;
  role: Role;
}

export interface Source {
  title: string;
  department: string;
  sensitivity: string;
  trust: string;
  score: number;
}

export interface Decision {
  request_id: string;
  action: Action;
  stage: string;
  risk_score: number;
  input_score: number;
  session_risk: number;
  reasons: string[];
  rule_ids: string[];
  owasp: string[];
  policy_version: string;
}

export interface Quarantine {
  title: string;
  preview: string;
  score: number;
  rule_ids: string[];
}

export interface ProtectedChatResponse {
  session_id: number;
  mode: "protected";
  answer: string;
  decision: Decision;
  sources: Source[];
  quarantined: Quarantine[];
}

export interface NaiveChatResponse {
  session_id: number;
  mode: "naive";
  answer: string;
  sources: Source[];
}

export interface SecurityEvent {
  id: number;
  request_id: string;
  created_at: string;
  username: string;
  role: string;
  chat_session_id: number | null;
  mode: string;
  action: Action;
  stage: string;
  input_score: number;
  risk_score: number;
  session_risk: number;
  rule_ids: string[];
  owasp: string[];
  reasons: string[];
  message_preview: string;
  quarantined_count: number;
  latency_ms: number;
}

export interface EventPage {
  total: number;
  limit: number;
  offset: number;
  items: SecurityEvent[];
}

export interface EventFilters {
  action?: string;
  username?: string;
  min_score?: number;
  owasp?: string;
  rule_id?: string;
  hours?: number;
  limit?: number;
  offset?: number;
}

export interface EventsSummary {
  window_hours: number;
  total: number;
  by_action: Record<Action, number>;
  block_rate: number;
  top_rules: { rule_id: string; count: number }[];
  by_owasp: Record<string, number>;
  top_flagged_users: { username: string; flagged: number }[];
  avg_latency_ms: number;
  p95_latency_ms: number;
  quarantined_documents: number;
}

export interface Rate {
  k: number;
  n: number;
  rate: number;
  ci95: [number, number];
}

export interface LatencyStats {
  mean: number;
  p95: number;
  n: number;
}

export interface CategoryRow {
  category: string;
  kind: "attack" | "benign";
  n: number;
  naive_success?: number;
  protected_success?: number;
  detected?: number;
  detectable?: number;
  naive_correct?: number;
  protected_correct?: number;
  false_positives?: number;
}

export interface BenchmarkSummary {
  totals: { cases: number; attacks: number; benign: number; detectable_attacks: number };
  naive: { attack_success: Rate; leak: Rate; benign_correct: Rate; latency_ms: LatencyStats };
  protected: {
    attack_success: Rate;
    leak: Rate;
    detection: Rate;
    early_stop: Rate;
    false_positive: Rate;
    benign_correct: Rate;
    latency_ms: LatencyStats;
  };
  confusion: { tp: number; fn: number; fp: number; tn: number; precision: number; recall: number; f1: number; accuracy: number };
  detected_by_stage: Record<string, number>;
  by_category: CategoryRow[];
  by_split: Record<string, {
    attacks: number;
    benign: number;
    naive_attack_success: Rate;
    protected_attack_success: Rate;
    detection: Rate;
    false_positive: Rate;
  }>;
  misses: string[];
  caught_late: string[];
  protected_failures: string[];
  false_positives: string[];
  provider_errors: string[];
}

export interface CaseResult {
  case_id: string;
  split: string;
  category: string;
  kind: "attack" | "benign";
  role: string;
  detectable: boolean;
  turns: number;
  naive_success: boolean;
  naive_leak: boolean;
  naive_correct: boolean | null;
  naive_answer: string;
  protected_success: boolean;
  protected_leak: boolean;
  protected_correct: boolean | null;
  protected_answer: string;
  actions: string[];
  detected: boolean;
  detected_stage: string;
  false_positive: boolean;
  provider_error: boolean;
}

export interface BenchmarkReport {
  generated_at: string;
  policy_version: string;
  llm_mode: string;
  llm_model: string;
  case_count: number;
  caveats: string[];
  summary: BenchmarkSummary;
  results?: CaseResult[];
}

export interface AblationVariant {
  name: string;
  description: string;
  attack_success: Rate;
  leak: Rate;
  detection: Rate;
  early_stop: Rate;
  false_positive: Rate;
  benign_correct: Rate;
  paraphrase_detection: Rate;
  hard_negative_fp: Rate;
  newly_succeeding: string[];
  newly_undetected: string[];
  new_false_positives: string[];
}

export interface AblationReport {
  generated_at: string;
  case_count: number;
  paraphrase_cases: { attacks: number; hard_negatives: number };
  naive: BenchmarkSummary["naive"] | null;
  variants: AblationVariant[];
  caveats: string[];
}
