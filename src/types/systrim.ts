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
