package quality

import "github.com/sevenhi/daepulse/internal/config"

// Policy stores user-configurable quality monitoring settings in data/quality/policy.json.
type Policy struct {
	Enabled               bool     `json:"enabled"`
	SubStoreURL           string   `json:"substore_url"`
	CoreType              string   `json:"core_type"`
	CorePath              string   `json:"core_path"`
	CoreSHA256            string   `json:"core_sha256"`
	DownloadMirror        string   `json:"download_mirror"`
	DownloadProxy         string   `json:"download_proxy"`
	BypassDSCP            int      `json:"bypass_dscp"`
	BatchSize             int      `json:"batch_size"`
	ScheduleMode          string   `json:"schedule_mode"`                     // "weekly" | "interval" | "manual"
	ScheduleWeekdays      []int    `json:"schedule_weekdays"`                 // 0=Sun..6=Sat, default [6]
	ScheduleTimeHHMM      string   `json:"schedule_time_hhmm"`                // default "03:00"
	ScheduleIntervalH     int      `json:"schedule_interval_h"`               // default 6 for new policy (legacy normalized to 168 only when <1)
	ScheduleAnchorHHMM    string   `json:"schedule_anchor_hhmm,omitempty"`    // peak-covering interval anchor e.g. "02:30"; empty keeps legacy relative phase
	Timezone              string   `json:"timezone,omitempty"`                // IANA timezone; default "Asia/Shanghai"; empty = legacy local
	EvidenceTier          string   `json:"evidence_tier,omitempty"`           // "monitor_streaming" | "builtin_reachability"
	EvidenceTierConfirmed bool     `json:"evidence_tier_confirmed,omitempty"` // explicit admin confirmation of weaker builtin_reachability disclosure
	AuthRevision          uint64   `json:"auth_revision"`
	EvidenceGeneration    uint64   `json:"evidence_generation,omitempty"` // monotonic counter incremented on every evidence_tier change; binds windows and in-flight rounds
	BlackoutWindows       []string `json:"blackout_windows"`              // default ["19:30-23:30"]
	PublishMode           string   `json:"publish_mode"`                  // "auto_safe" | "manual"
	ExcludedAICountries   []string `json:"excluded_ai_countries"`         // default ["HK","CN","RU","MO"]
	PinnedAINodes         []string `json:"pinned_ai_nodes"`               // default []
	MinScoreDelta         float64  `json:"min_score_delta"`               // default 15
	ReplaceAfterFails     int      `json:"replace_after_fails"`           // default 2
	MaxRunsRetained       int      `json:"max_runs_retained"`             // default 30
	EnableSpeedTest       bool     `json:"enable_speed_test"`             // default false
}

func DefaultPolicy(cfg config.QualityConfig) Policy {
	coreType := cfg.CoreType
	if coreType == "" {
		coreType = "mihomo"
	}
	batch := cfg.BatchSize
	if batch < 1 || batch > 100 {
		batch = 20
	}
	dscp := cfg.BypassDSCP
	if dscp < 0 || dscp > 63 {
		dscp = 4
	}
	return Policy{
		Enabled:             cfg.Enabled,
		SubStoreURL:         cfg.SubStoreURL,
		CoreType:            coreType,
		CorePath:            cfg.CorePath,
		CoreSHA256:          cfg.CoreSHA256,
		DownloadMirror:      cfg.DownloadMirror,
		DownloadProxy:       cfg.DownloadProxy,
		BypassDSCP:          dscp,
		BatchSize:           batch,
		ScheduleMode:        "interval",
		ScheduleWeekdays:    []int{6}, // preserved for weekly compatibility
		ScheduleTimeHHMM:    "03:00",  // preserved for weekly compatibility
		ScheduleIntervalH:   6,
		ScheduleAnchorHHMM:  "02:30",
		Timezone:            "Asia/Shanghai",
		EvidenceTier:        EvidenceTierMonitorStreaming,
		EvidenceGeneration:  1,
		AuthRevision:        1,
		BlackoutWindows:     []string{"19:30-23:30"},
		PublishMode:         "manual",
		ExcludedAICountries: []string{"HK", "CN", "RU", "MO"},
		PinnedAINodes:       []string{},
		MinScoreDelta:       15,
		ReplaceAfterFails:   2,
		MaxRunsRetained:     30,
		EnableSpeedTest:     false,
	}
}

func (p *Policy) Normalize() {
	if p.AuthRevision == 0 {
		p.AuthRevision = 1
	}
	if p.CoreType == "" {
		p.CoreType = "mihomo"
	}
	if p.BatchSize < 1 || p.BatchSize > 100 {
		p.BatchSize = 20
	}
	if p.BypassDSCP < 0 || p.BypassDSCP > 63 {
		p.BypassDSCP = 4
	}
	switch p.ScheduleMode {
	case "weekly", "interval", "manual":
	default:
		p.ScheduleMode = "weekly"
	}
	if len(p.ScheduleWeekdays) == 0 && p.ScheduleMode == "weekly" {
		p.ScheduleWeekdays = []int{6}
	}
	if p.ScheduleTimeHHMM == "" {
		p.ScheduleTimeHHMM = "03:00"
	}
	if p.ScheduleIntervalH < 1 {
		p.ScheduleIntervalH = 168
	}
	switch p.PublishMode {
	case "auto_safe":
	case "manual", "assisted":
		p.PublishMode = "manual"
	default:
		p.PublishMode = "manual"
	}
	if p.MinScoreDelta <= 0 {
		p.MinScoreDelta = 15
	}
	if p.ReplaceAfterFails < 1 {
		p.ReplaceAfterFails = 2
	}
	if p.MaxRunsRetained < 5 {
		p.MaxRunsRetained = 30
	}
	if p.ExcludedAICountries == nil {
		p.ExcludedAICountries = []string{"HK", "CN", "RU", "MO"}
	}
	if p.PinnedAINodes == nil {
		p.PinnedAINodes = []string{}
	}
	if p.BlackoutWindows == nil {
		p.BlackoutWindows = []string{}
	}
}

// PublicPolicy masks sensitive subscription URL details for read-only display.
type PublicPolicy struct {
	Enabled                bool     `json:"enabled"`
	SubStoreConfigured     bool     `json:"substore_configured"`
	SubscriptionCount      int      `json:"subscription_count"`
	CoreType               string   `json:"core_type"`
	DownloadMirror         string   `json:"download_mirror"`
	BypassDSCP             int      `json:"bypass_dscp"`
	BatchSize              int      `json:"batch_size"`
	ScheduleMode           string   `json:"schedule_mode"`
	ScheduleWeekdays       []int    `json:"schedule_weekdays"`
	ScheduleTimeHHMM       string   `json:"schedule_time_hhmm"`
	ScheduleIntervalH      int      `json:"schedule_interval_h"`
	ScheduleAnchorHHMM     string   `json:"schedule_anchor_hhmm,omitempty"`
	Timezone               string   `json:"timezone,omitempty"`
	EvidenceTier           string   `json:"evidence_tier,omitempty"`
	AuthRevision           uint64   `json:"auth_revision"`
	EvidenceGeneration     uint64   `json:"evidence_generation"`
	EvidenceTierConfirmed  bool     `json:"evidence_tier_confirmed"`
	EvidenceCapabilityNote string   `json:"evidence_capability_note,omitempty"`
	BlackoutWindows        []string `json:"blackout_windows"`
	PublishMode            string   `json:"publish_mode"`
	ExcludedAICountries    []string `json:"excluded_ai_countries"`
	PinnedAINodes          []string `json:"pinned_ai_nodes"`
	MinScoreDelta          float64  `json:"min_score_delta"`
	ReplaceAfterFails      int      `json:"replace_after_fails"`
	MaxRunsRetained        int      `json:"max_runs_retained"`
	EnableSpeedTest        bool     `json:"enable_speed_test"`
	Warnings               []string `json:"warnings,omitempty"`
}

type HostResources struct {
	FreeDiskMB  int64  `json:"free_disk_mb"`
	AvailMemMB  int64  `json:"avail_mem_mb"`
	DiskOK      bool   `json:"disk_ok"`
	MemOK       bool   `json:"mem_ok"`
	Arch        string `json:"arch"`
	OS          string `json:"os"`
	Recommended bool   `json:"recommended"`
	Message     string `json:"message"`
}

type DetectedCore struct {
	Type           string `json:"type"`
	Path           string `json:"path"`
	Version        string `json:"version"`
	SHA256         string `json:"sha256"`
	MatchesCatalog bool   `json:"matches_catalog"`
}

type CoreCatalogEntry struct {
	Type          string `json:"type"`
	Version       string `json:"version"`
	Arch          string `json:"arch"`
	URL           string `json:"url"`
	ArchiveSHA256 string `json:"archive_sha256,omitempty"`
	BinarySHA256  string `json:"binary_sha256,omitempty"`
	Status        string `json:"status"` // "supported" | "coming_soon"
	Note          string `json:"note,omitempty"`
}

type MirrorPreset struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Prefix string `json:"prefix"`
}

type CoreStatus struct {
	Installed      bool               `json:"installed"`
	CoreType       string             `json:"core_type"`
	CorePath       string             `json:"core_path,omitempty"`
	CoreVersion    string             `json:"core_version,omitempty"`
	CoreSHA256     string             `json:"core_sha256,omitempty"`
	Installing     bool               `json:"installing"`
	InstallStage   string             `json:"install_stage,omitempty"`
	InstallPercent int                `json:"install_percent"`
	InstallError   string             `json:"install_error,omitempty"`
	Resources      HostResources      `json:"resources"`
	DetectedLocal  []DetectedCore     `json:"detected_local"`
	Catalog        []CoreCatalogEntry `json:"catalog"`
	Mirrors        []MirrorPreset     `json:"mirrors"`
}

type InstallCoreRequest struct {
	Mode          string `json:"mode"`           // "local" | "download"
	CoreType      string `json:"core_type"`      // "mihomo"
	LocalPath     string `json:"local_path"`     // used when mode == "local"
	Mirror        string `json:"mirror"`         // "auto" | "" | custom prefix
	ProxyURL      string `json:"proxy_url"`      // optional http/socks proxy
	SubStoreURL   string `json:"substore_url"`   // optional: set & enable together
	EnableQuality bool   `json:"enable_quality"` // default true when invoked from wizard
}

type NodeScore struct {
	AIRepeat            string                     `json:"ai_repeat,omitempty"`
	RepeatP95           int                        `json:"repeat_p95,omitempty"`
	Identity            string                     `json:"identity,omitempty"`
	ObservedAlias       string                     `json:"observed_alias,omitempty"`
	Details             map[string]ProbeDetail     `json:"probe_details,omitempty"`
	Business            BusinessHistory            `json:"-"`
	Evidence            map[string]Assessment      `json:"evidence,omitempty"`
	FailureWindow       string                     `json:"failure_window,omitempty"`
	EvidenceTier        string                     `json:"evidence_tier,omitempty"`
	BuiltinReachability *BuiltinReachabilityReport `json:"builtin_reachability,omitempty"`
	BuiltinRepeatChecks map[string]bool            `json:"-"`

	Alias                   string `json:"alias,omitempty"`
	VerifiedAI              bool   `json:"verified_ai,omitempty"`
	Binding                 string `json:"-"`
	HistoryBinding          string `json:"-"`
	CurrentBusinessObserved bool   `json:"-"`
	CertMode                string `json:"-"`
	CertModeSource          string `json:"-"`
	InsecureTLS             bool   `json:"-"`
	businessContext         *businessContext
	RunID                   string             `json:"run_id,omitempty"`
	AIFailures              int                `json:"ai_failures,omitempty"`
	AIStreak                int                `json:"ai_streak,omitempty"`
	AIWindow                string             `json:"ai_window,omitempty"`
	Checks                  map[string]bool    `json:"checks,omitempty"`
	BusinessReady           bool               `json:"-"`
	Name                    string             `json:"name"`
	Provider                string             `json:"provider,omitempty"`
	Proto                   string             `json:"proto"`
	CountryCF               string             `json:"country_cf,omitempty"`
	CountryIPInfo           string             `json:"country_ipinfo,omitempty"`
	ASN                     string             `json:"asn,omitempty"`
	ExitHash                string             `json:"exit_hash,omitempty"`
	Alive                   bool               `json:"alive"`
	ConsecFails             int                `json:"consec_fails"`
	UptimeEWMA              float64            `json:"uptime_ewma"`
	P50MS                   int                `json:"p50_ms"`
	P95MS                   int                `json:"p95_ms"`
	SpeedMbps               float64            `json:"speed_mbps,omitempty"`
	AIReady                 bool               `json:"ai_ready"`
	StreamReady             bool               `json:"stream_ready"`
	Tags                    []string           `json:"tags,omitempty"`
	GroupScores             map[string]float64 `json:"group_scores"`
	InLiveGroups            []string           `json:"in_live_groups,omitempty"`
	LastCheckedAt           string             `json:"last_checked_at"`
	ErrorKind               string             `json:"error_kind,omitempty"`
}

type QualityRun struct {
	ID          string         `json:"id"`
	Trigger     string         `json:"trigger"` // "schedule" | "manual"
	Backend     string         `json:"backend"` // "mihomo" | "dae_native"
	Status      string         `json:"status"`  // "running" | "succeeded" | "failed" | "canceled"
	Phase       string         `json:"phase"`
	ProgressPct int            `json:"progress_pct"`
	StartedAt   string         `json:"started_at"`
	FinishedAt  string         `json:"finished_at,omitempty"`
	TotalNodes  int            `json:"total_nodes"`
	Stage1Alive int            `json:"stage1_alive"`
	Stage2Done  int            `json:"stage2_done"`
	Error       string         `json:"error,omitempty"`
	Summary     map[string]any `json:"summary,omitempty"`
	Nodes       []NodeScore    `json:"nodes,omitempty"`
}

type GroupRecommendation struct {
	Group    string   `json:"group"`
	Current  []string `json:"current"`
	Proposed []string `json:"proposed"`
	Added    []string `json:"added"`
	Removed  []string `json:"removed"`
	Reason   string   `json:"reason"`
}

type StatusResponse struct {
	Enabled                bool                  `json:"enabled"`
	Mode                   string                `json:"mode"` // "dae_native" | "full"
	CoreReady              bool                  `json:"core_ready"`
	CoreType               string                `json:"core_type"`
	Running                bool                  `json:"running"`
	CurrentRun             *QualityRun           `json:"current_run,omitempty"`
	LastRun                *QualityRun           `json:"last_run,omitempty"`
	NextRunAt              string                `json:"next_run_at,omitempty"`
	ScheduleMode           string                `json:"schedule_mode"`
	ScheduleWeekdays       []int                 `json:"schedule_weekdays"`
	ScheduleTimeHHMM       string                `json:"schedule_time_hhmm"`
	ScheduleIntervalH      int                   `json:"schedule_interval_h"`
	ScheduleAnchorHHMM     string                `json:"schedule_anchor_hhmm,omitempty"`
	Timezone               string                `json:"timezone,omitempty"`
	EvidenceTier           string                `json:"evidence_tier,omitempty"`
	EvidenceTierConfirmed  bool                  `json:"evidence_tier_confirmed"`
	EvidenceCapabilityNote string                `json:"evidence_capability_note,omitempty"`
	Warnings               []string              `json:"warnings,omitempty"`
	BlackoutWindows        []string              `json:"blackout_windows"`
	InBlackoutNow          bool                  `json:"in_blackout_now"`
	PublishMode            string                `json:"publish_mode"`
	SubStoreConfigured     bool                  `json:"substore_configured"`
	SubscriptionCount      int                   `json:"subscription_count"`
	TotalScored            int                   `json:"total_scored"`
	AliveCount             int                   `json:"alive_count"`
	AIReadyCount           int                   `json:"ai_ready_count"`
	Recommendations        []GroupRecommendation `json:"recommendations,omitempty"`
}
