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

export interface PackageDetails {
  package_id: string;
  name: string;
  publisher: string | null;
  install_date: string | null;
  last_used: string | null;
  last_used_source: string;
  install_location: string | null;
  estimated_size_mb: number | null;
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

export interface DriverUpdateResult {
  device_name: string;
  status: "updated" | "up_to_date" | "needs_admin" | "error" | string;
  message: string;
}

export type PortRiskLevel = "critical_exposed" | "warn_exposed" | "safe_local";

export interface ListeningPort {
  protocol: string;
  address: string;
  port: number;
  process_name: string;
  exposed_externally: boolean;
  risk_level: PortRiskLevel;
  service_hint: string;
  risk_reason: string;
  can_block: boolean;
  blocked_by_systrim: boolean;
}

export type CveSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "none"
  | "unknown";

export interface CveEntry {
  id: string;
  severity: CveSeverity;
  cvss_score: number | null;
  description: string;
  reference_url: string;
}

export interface PackageVulnerabilityReport {
  package_id: string;
  name: string;
  highest_severity: CveSeverity;
  cves: CveEntry[];
  ai_summary: string | null;
  source: string;
}

export interface PortFirewallResult {
  protocol: string;
  port: number;
  blocked: boolean;
  message: string;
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

export type DiskCategory =
  | "system_cache"
  | "gpu_shader"
  | "dev_cache"
  | "stale_project";

export interface DiskTarget {
  id: string;
  name: string;
  category: DiskCategory;
  path: string;
  size_bytes: number;
  file_count: number;
  safe_to_clean: boolean;
  description: string;
}

export interface DiskScanReport {
  generated_at: string;
  scan_duration_ms: number;
  total_reclaimable_bytes: number;
  targets: DiskTarget[];
}

export interface CleanResult {
  path: string;
  freed_bytes: number;
  removed_entries: number;
  warnings: string[];
}

export type ThermalStatus = "normal" | "warm" | "hot";

export interface ThermalSensor {
  label: string;
  temperature_c: number;
  max_c: number | null;
  critical_c: number | null;
  status: ThermalStatus;
}

export interface GpuTelemetry {
  name: string;
  temperature_c: number | null;
  utilization_percent: number | null;
  vram_used_mb: number | null;
  vram_total_mb: number | null;
  fan_percent: number | null;
}

export interface DiskHealth {
  name: string;
  mount_point: string;
  fs_type: string;
  total_gb: number;
  used_gb: number;
  free_percent: number;
  smart_status: string;
}

export interface BatteryHealth {
  present: boolean;
  charge_percent: number | null;
  status: string;
  wear_percent: number | null;
}

export interface HealthReport {
  generated_at: string;
  os_family: string;
  health_score: number;
  cpu_brand: string;
  cpu_temp_c: number | null;
  cpu_usage_percent: number;
  ram_used_gb: number;
  ram_total_gb: number;
  uptime_hours: number;
  sensors: ThermalSensor[];
  gpu: GpuTelemetry | null;
  disks: DiskHealth[];
  battery: BatteryHealth;
  sensor_note: string | null;
}

export interface HealthAiAdvice {
  component: string;
  status: string;
  diagnosis: string;
  actions: string[];
}

export interface HealthAiReport {
  provider_used: string;
  model_used: string;
  summary: string;
  advice: HealthAiAdvice[];
  raw_response: string | null;
}

export interface TelemetrySample {
  timestamp: string;
  cpu_temp_c: number | null;
  cpu_usage_percent: number;
  gpu_temp_c: number | null;
  gpu_usage_percent: number | null;
  ram_used_percent: number;
}

export interface TelemetryHistoryResponse {
  window_minutes: number;
  sample_interval_secs: number;
  samples: TelemetrySample[];
}

export type CorrelationModule = "health" | "security" | "diagnostics" | "disk";

export interface ModuleSignal {
  module: CorrelationModule;
  label: string;
  value: string;
}

export interface CorrelatedIncident {
  id: string;
  title: string;
  severity: Severity;
  summary: string;
  root_cause: string;
  signals: ModuleSignal[];
  recommended_actions: string[];
  target_tab: string;
}

export interface ModuleSnapshotSummary {
  health_score: number;
  security_score: number;
  critical_log_clusters: number;
  reclaimable_mb: number;
  old_drivers_count: number;
  outdated_packages_count: number;
}

export interface UnifiedCorrelationReport {
  generated_at: string;
  unified_score: number;
  overall_verdict: string;
  modules_summary: ModuleSnapshotSummary;
  incidents: CorrelatedIncident[];
}

export interface UnifiedCorrelationBundle {
  report: UnifiedCorrelationReport;
  health: HealthReport;
  security: SecurityAuditReport;
  diagnostics: DiagnosticDigest;
  disk: DiskScanReport;
}

export type BootImpact = "high" | "medium" | "low";
export type BootAction = "disable" | "defer" | "restore";

export interface BootEntry {
  id: string;
  name: string;
  command: string;
  location: string;
  source_kind: string;
  impact: BootImpact;
  estimated_ms: number | null;
  enabled: boolean;
  deferred: boolean;
  can_rollback: boolean;
  description: string;
}

export interface BootProfileReport {
  generated_at: string;
  os_family: string;
  total_boot_seconds: number | null;
  firmware_seconds: number | null;
  os_seconds: number | null;
  measurement_source: string;
  entries: BootEntry[];
}

export interface BootActionResult {
  entry_id: string;
  action: BootAction;
  success: boolean;
  message: string;
}

export interface VampireProcess {
  pid: number;
  name: string;
  memory_mb: number;
  cpu_percent: number;
  impact: BootImpact;
  reason: string;
  is_background: boolean;
  protected: boolean;
}

export interface VampireReport {
  generated_at: string;
  os_family: string;
  total_vampire_ram_mb: number;
  processes: VampireProcess[];
}

export interface ProcessKillResult {
  pid: number;
  name: string;
  success: boolean;
  message: string;
}
