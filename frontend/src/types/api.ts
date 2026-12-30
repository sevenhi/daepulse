export interface RuntimeSnapshot {
  observed_at: string | null;
  instance_id: string | null;
  state: string;
  started_at: string | null;
  uptime_seconds: number;
  generation_id: string | null;
  config_revision: string | null;
  activated_at: string | null;
  datapath_kind: string | null;
  datapath_state: string | null;
  datapath_health: string | null;
  connections: { tcp: number; udp: number; total: number };
  bytes: { upload: number; download: number };
  rates: { window_seconds: number; upload_bps: number; download_bps: number };
}

export interface HealthSlot {
  state: string;
  latency_ms: number | null;
  moving_avg_ms: number | null;
  avg10_ms: number | null;
  observed_at: string | null;
  error: string | null;
}

export interface GroupSummary {
  id: string;
  name: string;
  policy: string | null;
  member_count: number;
  selection: {
    tcp_member_id: string | null;
    tcp_member_name: string;
    tcp_health?: HealthSlot | null;
    udp_member_id: string | null;
    udp_member_name: string;
    udp_health?: HealthSlot | null;
  };
}

export interface GroupMember {
  id: string;
  name: string;
  kind: string;
  protocol: string | null;
  health: Record<string, HealthSlot>;
}

export interface GroupDetail {
  id: string;
  name: string;
  policy: string | null;
  members: GroupMember[];
  selection: {
    tcp?: { member_id: string | null; source?: string };
    udp?: { member_id: string | null; source?: string };
  };
}

export interface OutboundStat {
  name: string;
  kind?: string;
  active_connections: number;
  total_connections?: number;
  upload_bytes: number;
  download_bytes: number;
  errors: number;
}

export interface RankingItem {
  name: string;
  count: number;
}

export interface KnownDevice {
  ip: string;
  name: string;
  source: string;
}

export interface OverviewResponse {
  connected: boolean;
  error?: string;
  dae_version?: string;
  runtime?: RuntimeSnapshot;
  memory?: { rss_bytes: number; kernel_ebpf_bytes: number; sampled_at?: string };
  direct_stats?: { enabled: boolean; attached: boolean; up_bytes: number; down_bytes: number; last_error: string | null };
  groups: GroupSummary[];
  outbounds: OutboundStat[];
  rankings: {
    top_exits: RankingItem[];
    top_domains: RankingItem[];
    top_devices: RankingItem[];
  };
  known_devices?: KnownDevice[];
  telemetry_enabled: boolean;
}

export interface TrafficSample {
  at: string;
  upload_bps: number;
  download_bps: number;
  connections: number | null;
}

export interface MemorySample {
  at: string;
  rss_bytes: number;
  kernel_ebpf_bytes: number;
}

export interface ChainItem {
  id: string;
  name: string;
}

export interface ConnectionItem {
  id: string;
  network: 'tcp' | 'udp';
  state: string;
  src: string;
  src_ip: string;
  device_name: string;
  dst: string;
  domain: string | null;
  outbound: string | null;
  chain: ChainItem[];
  rule_expression: string | null;
  started_at: string | null;
  upload_bytes: number;
  download_bytes: number;
  upload_bps: number;
  download_bps: number;
}

export interface FlowItem {
  id: string;
  network: string;
  state: string;
  src: string;
  src_ip: string;
  device_name: string;
  dst: string;
  domain: string | null;
  outbound: string | null;
  chain: ChainItem[];
  rule_expression: string | null;
  started_at: string | null;
  ended_at: string | null;
}

export interface DnsAnswer {
  type: string;
  ttl: number;
  data: string;
}

export interface DnsLogRecord {
  id: string;
  observed_at: string;
  src: string;
  src_ip: string;
  device_name: string;
  domain: string;
  type: string;
  status: string;
  cached: boolean;
  upstream: string | null;
  elapsed_ms: number;
  answers: DnsAnswer[];
}

export interface DnsCacheEntry {
  entry_id: string;
  domain: string;
  type: string;
  status: string;
  answers: DnsAnswer[];
}

export interface TelemetrySummary {
  enabled: boolean;
  available: boolean;
  builtin?: boolean;
  can_toggle?: boolean;
  interval_minutes?: number;
  generated_at?: number;
  snapshot_count?: number;
  last_attempt_failed?: boolean;
  backup?: string;
  peak?: string | null;
  sg_peak?: string | null;
  current?: {
    at: number;
    since: number;
    groups: { name: string; member_count: number; tcp: string; udp: string }[];
    lan: { available_mb: number | null; conn_pct: number | null; google_rule: boolean | null; v6_route: boolean | null };
    dns: { PTR: boolean; TCP: boolean; UDP: boolean };
    app: { agy_requests: number | null; agy_after: number | null; agy_last_error: string | null; agy_latest: string | null; codex_retry: number | null; codex_region: number | null; codex_rows: number | null };
    sites: { host: string; code: number; ms: number; expected: number }[];
    sample: { done: number | null; planned: number | null; continuous: boolean | null; latest: string | null; source: string | null };
  };
  ai_history?: { at: number; tcp: string; udp: string }[];
  expected?: Record<string, number>;
}

export interface ProbeRow {
  at: number;
  service: string;
  ms: number;
  code: number;
}

export interface AuditEntry {
  id: number;
  at: string;
  action: string;
  target: string;
  status: string;
  client_ip: string | null;
  detail: Record<string, unknown>;
}

export interface HostResources {
  free_disk_mb: number;
  avail_mem_mb: number;
  disk_ok: boolean;
  mem_ok: boolean;
  arch: string;
  os: string;
  recommended: boolean;
  message: string;
}

export interface DetectedCore {
  type: string;
  path: string;
  version: string;
  sha256: string;
  matches_catalog: boolean;
}

export interface CoreCatalogEntry {
  type: string;
  version: string;
  arch: string;
  url: string;
  archive_sha256?: string;
  binary_sha256?: string;
  status: 'supported' | 'coming_soon';
  note?: string;
}

export interface MirrorPreset {
  id: string;
  label: string;
  prefix: string;
}

export interface QualityCoreStatus {
  installed: boolean;
  core_type: string;
  core_path?: string;
  core_version?: string;
  core_sha256?: string;
  installing: boolean;
  install_stage?: string;
  install_percent: number;
  install_error?: string;
  resources: HostResources;
  detected_local: DetectedCore[];
  catalog: CoreCatalogEntry[];
  mirrors: MirrorPreset[];
}

export interface NodeScore {
  name: string;
  provider?: string;
  proto: string;
  country_cf?: string;
  country_ipinfo?: string;
  asn?: string;
  exit_hash?: string;
  alive: boolean;
  consec_fails: number;
  uptime_ewma: number;
  p50_ms: number;
  p95_ms: number;
  speed_mbps?: number;
  ai_ready: boolean;
  alias?:string;
  checks?:Record<string,boolean>;
  probe_details?: Record<string,{code:number;ms:number;error?:string}>;
  ai_repeat?: 'passed' | 'failed' | 'unconfirmed';
  identity?: 'exact' | 'tcp';
  observed_alias?: string;
  ai_streak?:number;
  verified_ai?:boolean;
  evidence?: Record<string, { windows: number; peak: boolean; p95_ms: number; reason: string; ready: boolean; failures: number }>;
  stream_ready: boolean;
  tags?: string[];
  group_scores: Record<string, number>;
  in_live_groups?: string[];
  last_checked_at: string;
  error_kind?: string;
}

export interface QualityRun {
  id: string;
  trigger: string;
  backend: string;
  status: 'running' | 'succeeded' | 'failed' | 'canceled';
  phase: string;
  progress_pct: number;
  started_at: string;
  finished_at?: string;
  total_nodes: number;
  stage1_alive: number;
  stage2_done: number;
  error?: string;
  summary?: Record<string, unknown>;
}

export interface GroupRecommendation {
  group: string;
  current: string[];
  proposed: string[];
  added: string[];
  removed: string[];
  reason: string;
}

export interface QualityStatus {
  enabled: boolean;
  mode: 'dae_native' | 'full';
  core_ready: boolean;
  core_type: string;
  running: boolean;
  current_run?: QualityRun;
  last_run?: QualityRun;
  next_run_at?: string;
  schedule_mode: 'weekly' | 'interval' | 'manual';
  schedule_weekdays: number[];
  schedule_time_hhmm: string;
  schedule_interval_h: number;
  schedule_anchor_hhmm?: string;
  timezone?: string;
  evidence_tier?: string;
  evidence_tier_confirmed?: boolean;
  evidence_capability_note?: string;
  warnings?: string[];
  blackout_windows: string[];
  in_blackout_now: boolean;
  publish_mode: 'auto_safe' | 'manual';
  substore_configured: boolean;
  subscription_count?: number;
  total_scored: number;
  alive_count: number;
  ai_ready_count: number;
  recommendations?: GroupRecommendation[];
}

export interface QualityPolicy {
  enabled: boolean;
  substore_configured: boolean;
  subscription_count?: number;
  core_type: string;
  download_mirror: string;
  bypass_dscp: number;
  batch_size: number;
  schedule_mode: 'weekly' | 'interval' | 'manual';
  schedule_weekdays: number[];
  schedule_time_hhmm: string;
  schedule_interval_h: number;
  schedule_anchor_hhmm?: string;
  timezone?: string;
  evidence_generation?: number;
  auth_revision?: number;
  evidence_tier?: string;
  evidence_tier_confirmed?: boolean;
  evidence_capability_note?: string;
  warnings?: string[];
  blackout_windows: string[];
  publish_mode: 'auto_safe' | 'manual';
  excluded_ai_countries: string[];
  pinned_ai_nodes: string[];
  min_score_delta: number;
  replace_after_fails: number;
  max_runs_retained: number;
  enable_speed_test: boolean;
}

export type AutoSafeReadinessStatus =
  | 'pass'
  | 'pending'
  | 'warn'
  | 'block'
  | 'unknown'
  | 'no_data'
  | 'not_applicable'
  | 'pending_commit_recheck';

export interface AutoSafeReadinessItem {
  id: string;
  title: string;
  status: AutoSafeReadinessStatus;
  detail: string;
  current_windows?: number;
  required_windows?: number;
  next_run_at?: string;
}

export interface AutoSafeReadiness {
  generated_at: string;
  read_only: boolean;
  summary_only: boolean;
  authorizes_publish: boolean;
  notice: string;
  publish_mode: string;
  auto_paused: boolean;
  auto_pause_reason?: string;
  evidence_tier: string;
  raw_evidence_tier?: string;
  evidence_tier_confirmed: boolean;
  evidence_capability_note: string;
  timezone?: string;
  schedule_mode: string;
  items: AutoSafeReadinessItem[];
  status_counts: Record<string, number>;
}

export interface SubscriptionPublicNode {
  name: string;
  proto: string;
  region: string;
  pinned?: boolean;
}

export interface SubscriptionSource {
  usage?: { remaining_bytes?: number; expires_at?: number };
  id: string;
  name: string;
  type: 'subscription_url' | 'manual_nodes';
  has_secret: boolean;
  enabled: boolean;
  pinned: boolean;
  auto_update_hours: number;
  format_detected?: string;
  node_count: number;
  region_counts?: Record<string, number>;
  proto_counts?: Record<string, number>;
  last_fetched_at?: string;
  last_error?: string;
  created_at: string;
  updated_at: string;
  nodes_preview?: SubscriptionPublicNode[];
}

export interface SubscriptionSummary {
  config_mode: 'auto' | 'fresh_managed' | 'existing_layered';
  total_sources: number;
  enabled_sources: number;
  total_nodes: number;
  pinned_nodes: number;
  region_counts: Record<string, number>;
  proto_counts: Record<string, number>;
  sources: SubscriptionSource[];
}

export interface SubscriptionPreview {
  format_detected: string;
  node_count: number;
  region_counts: Record<string, number>;
  proto_counts: Record<string, number>;
  nodes_preview: SubscriptionPublicNode[];
}

export interface ConnectivityResult {
  direct_ok: boolean;
  direct_ms: number;
  proxy_ok: boolean;
  proxy_ms: number;
  ai_ok: boolean;
  ai_ms: number;
  checked_at: string;
  summary: string;
}

export interface StudioLintCheck {
  id: string;
  title: string;
  status: 'pass' | 'warn' | 'fail';
  required: boolean;
  detail: string;
}

export interface StudioStepResult {
  name: string;
  status: 'ok' | 'fail' | 'skipped';
  duration_ms: number;
  detail?: string;
}

export interface StudioGroupDiff {
  group: string;
  kept?: string[];
  added?: string[];
  removed?: string[];
  pinned?: string[];
  skipped?: string[];
  reason?: string;
}

export interface StudioPublishResult {
  ok: boolean;
  mode: string;
  config_mode?: string;
  trigger?: string;
  rolled_back?: boolean;
  new_live_sha?: string;
  prev_sha?: string;
  message: string;
  steps?: StudioStepResult[];
  at: string;
}

export interface StudioRollbackInfo {
  mode: string;
  state: 'SYNCED' | 'STALE' | 'UNVERIFIED' | 'FRESH_READY' | 'READONLY' | 'ERROR';
  live_sha?: string;
  prev_sha?: string;
  deploy_enabled: boolean;
  detail: string;
}

interface AIReviewRow {
  name: string;
  reason: string;
  country?: string;
  asn?: string;
  score: number;
  p95: number;
  streak: number;
  seen?: number;
  moving?: number;
}

export interface StudioCandidateReport {
  ai_review?: {
    historical?: boolean;
    matched: number;
    total: number;
    tcp: number;
    members: AIReviewRow[];
    candidates: AIReviewRow[];
  };
  revision: string;
  generated_at: string;
  config_mode: 'fresh_managed' | 'existing_layered';
  publish_mode?: 'auto_safe' | 'manual';
  auto_paused?: boolean;
  auto_pause_reason?: string;
  last_auto_publish_at?: string;
  cooldown_hours?: number;
  has_changes?: boolean;
  custom_rule_count?: number;
  custom_rules_changed?: boolean;
  custom_group_count?: number;
  deploy_ready: boolean;
  deploy_block_msg?: string;
  lint_passed: number;
  lint_total: number;
  lint_checks: StudioLintCheck[];
  rollback: StudioRollbackInfo;
  recommendations: GroupRecommendation[];
  group_diffs?: StudioGroupDiff[];
  last_deploy?: StudioPublishResult;
  starter_preview?: string;
  node_count: number;
  pinned_ai_nodes?: string[];
}

export type StudioRuleMatchType =
  | 'domain_suffix'
  | 'domain_full'
  | 'domain_keyword'
  | 'geosite'
  | 'dip'
  | 'sip'
  | 'dport'
  | 'raw';

export interface StudioCustomRule {
  id: string;
  enabled: boolean;
  match_type: StudioRuleMatchType;
  value: string;
  action: string;
  comment?: string;
}

export interface StudioCustomGroup {
  id: string;
  name: string;
  policy: 'min_moving_avg' | 'min' | 'min_avg10' | 'fixed(0)' | 'random';
  mode: 'auto' | 'manual';
  manual_nodes?: string[];
  include_countries?: string[];
  exclude_countries?: string[];
  require_ai?: boolean;
  require_stream?: boolean;
  max_nodes: number;
  min_nodes: number;
  pinned_nodes?: string[];
}

export interface GeoDataFileInfo {
  name: string;
  path: string;
  real_path?: string;
  exists: boolean;
  size_bytes: number;
  mod_time?: string;
  sha12?: string;
}

export interface GeoDataConfig {
  auto_update: boolean;
  interval_days: number;
  mirror: string;
  source: string;
  last_updated?: string;
  last_error?: string;
}

export interface GeoDataStatus {
  files: GeoDataFileInfo[];
  config: GeoDataConfig;
  can_update: boolean;
  updating: boolean;
  detail?: string;
}

export interface StudioRulesResponse {
  custom_rules: StudioCustomRule[];
  custom_groups: StudioCustomGroup[];
  geodata: GeoDataConfig;
  available_nodes: string[];
}

export type SystemUpdateStatus =
  | 'installed'
  | 'latest'
  | 'unknown'
  | 'check_failed'
  | 'up_to_date'
  | 'update_available'
  | 'not_checked';

export interface SystemBinaryStatus {
  path: string;
  exists: boolean;
  size_bytes: number;
  modified_at?: string;
}

export interface SystemBackupItem {
  size_bytes: number;
  modified_at?: string;
}

export interface SystemBackupSummary {
  directory: string;
  prefix: string;
  exists: boolean;
  count: number;
  latest_at?: string;
  items: SystemBackupItem[];
}

export interface SystemComponentUpdate {
  name: string;
  installed_version: string;
  installed_version_status: SystemUpdateStatus;
  latest_version: string;
  latest_version_status: SystemUpdateStatus;
  status: SystemUpdateStatus;
  checksum_material_available: boolean;
  target_asset?: string;
  checksum_asset?: string;
  arch: string;
  os: string;
  binary: SystemBinaryStatus;
  backup: SystemBackupSummary;
  disk_free_bytes: number | null;
}

export interface SystemUpdatesResponse {
  latest_version: string;
  check_status: SystemUpdateStatus;
  checksum_material_available: boolean;
  rate_limited: boolean;
  cooldown_remaining_seconds: number;
  checked_at?: string;
  daepulse: SystemComponentUpdate;
  dae: SystemComponentUpdate;
}
