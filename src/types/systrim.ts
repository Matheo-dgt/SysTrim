export type RiskLevel = "safe" | "moderate" | "breaking";

export type RuleCategory =
  | "telemetry"
  | "bloatware"
  | "services"
  | "performance"
  | "cleanup";

export type ActionSpec =
  | { type: "service"; target: string; desired_state: string }
  | {
      type: "registry";
      hive: string;
      path: string;
      value_name: string;
      value_type: string;
      desired_value: string;
    }
  | { type: "appx"; target: string; desired_state: string }
  | { type: "sysctl"; target: string; desired_value: string }
  | { type: "cleanup"; target: string; desired_state: string };

export interface RuleStatus {
  id: string;
  name: string;
  category: RuleCategory;
  risk: RiskLevel;
  description: string;
  breaks_what: string;
  estimated_ram_mb: number;
  requires_admin: boolean;
  action: ActionSpec;
  current_state: string;
  already_applied: boolean;
}

export interface DiffItem {
  rule_id: string;
  rule_name: string;
  target: string;
  risk: RiskLevel;
  requires_admin: boolean;
  before: string;
  after: string;
  will_change: boolean;
  breaks_what: string;
}

export interface SnapshotEntry {
  rule_id: string;
  rule_name: string;
  action: ActionSpec;
  previous_state: string;
  applied_state: string;
}

export interface Snapshot {
  id: string;
  created_at: string;
  os: string;
  label: string;
  entries: SnapshotEntry[];
}

export interface ApplyReport {
  snapshot_id: string | null;
  applied_count: number;
  skipped_count: number;
  errors: string[];
}

export interface SystemInfo {
  os_family: "windows" | "linux" | string;
  os_name: string;
  os_version: string;
  hostname: string;
  cpu_brand: string;
  cpu_cores: number;
  total_memory_mb: number;
  used_memory_mb: number;
  process_count: number;
  is_elevated: boolean;
}

export type Severity = "critical" | "warning" | "info" | "noise";

export interface LogCluster {
  signature: string;
  source: string;
  event_id: number | null;
  level: string;
  count: number;
  first_seen: string;
  last_seen: string;
  sample_message: string;
  severity: Severity;
  known_noise: boolean;
  noise_reason: string | null;
}

export interface GhostEntry {
  location: string;
  name: string;
  missing_target: string;
}

export interface DiagnosticFinding {
  title: string;
  severity: Severity;
  category: string;
  root_cause: string;
  evidence: string;
  recommended_steps: string[];
  suggested_rule_id: string | null;
}

export interface DiagnosticDigest {
  generated_at: string;
  os_family: string;
  days_analyzed: number;
  raw_event_count: number;
  cluster_count: number;
  ignored_noise_count: number;
  pii_redacted: boolean;
  clusters: LogCluster[];
  ghost_entries: GhostEntry[];
  heuristic_findings: DiagnosticFinding[];
}

export type AiProvider = "ollama" | "openai_compatible";

export interface AiConfig {
  provider: AiProvider;
  endpoint: string;
  model: string;
  api_key: string | null;
}

export interface AiDiagnosisReport {
  provider_used: string;
  model_used: string;
  summary: string;
  findings: DiagnosticFinding[];
  raw_response: string | null;
}

export type CheckStatus = "pass" | "warn" | "fail" | "unknown";

export interface SecurityCheck {
  id: string;
  name: string;
  status: CheckStatus;
  detail: string;
  recommendation: string;
}

export interface OutdatedPackage {
  name: string;
  package_id: string;
  installed_version: string;
  available_version: string;
  source: string;
}

export interface DriverInfo {
  device_name: string;
  provider: string;
  device_class: string;
  version: string;
  driver_date: string;
  age_months: number | null;
  is_old: boolean;
  note: string | null;
}

export interface ListeningPort {
  protocol: string;
  address: string;
  port: number;
  process_name: string;
  exposed_externally: boolean;
}

export interface SecurityAuditReport {
  generated_at: string;
  os_family: string;
  security_score: number;
  hygiene_checks: SecurityCheck[];
  outdated_packages: OutdatedPackage[];
  drivers: DriverInfo[];
  listening_ports: ListeningPort[];
}
