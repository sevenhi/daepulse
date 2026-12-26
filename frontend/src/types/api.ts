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
  edge_at?: number | null;
  edge_nodes?: { name: string; country: string; ms: number; status: string; operator: string; exit: string; gemini: number | null; chatgpt: number | null; api: number | null }[];
  gcp_at?: number | null;
  gcp_summary?: string | null;
  gcp_experiments?: { name: string; status: string; detail: string }[];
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
