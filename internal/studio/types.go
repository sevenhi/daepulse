package studio

import "github.com/sevenhi/daepulse/internal/quality"

type LintCheck struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status"` // "pass" | "warn" | "fail"
	Required bool   `json:"required"`
	Detail   string `json:"detail"`
}

type StepResult struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // "ok" | "fail" | "skipped"
	DurationMS int64  `json:"duration_ms"`
	Detail     string `json:"detail,omitempty"`
}

type GroupDiff struct {
	Group       string   `json:"group"`
	Kept        []string `json:"kept,omitempty"`
	Added       []string `json:"added,omitempty"`
	Removed     []string `json:"removed,omitempty"`
	Pinned      []string `json:"pinned,omitempty"`
	Skipped     []string `json:"skipped,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	CertMode    string   `json:"cert_mode,omitempty"`
	InsecureTLS bool     `json:"insecure_tls,omitempty"`
}

type RollbackInfo struct {
	Mode          string `json:"mode"`  // "readonly" | "local"
	State         string `json:"state"` // "SYNCED" | "STALE" | "UNVERIFIED" | "FRESH_READY" | "READONLY" | "ERROR"
	LiveSHA       string `json:"live_sha,omitempty"`
	PrevSHA       string `json:"prev_sha,omitempty"`
	DeployEnabled bool   `json:"deploy_enabled"`
	Detail        string `json:"detail"`
}

type DeployPayload struct {
	ConfigMode               string
	Trigger                  string // "manual" | "auto_safe"
	FullConfig               string
	RedactedPreview          string
	PinnedAINodes            []string
	ExpectedLiveSHA          string
	ExpectedPolicyJSON       string `json:"-"`
	ExpectedRunID            string `json:"-"`
	ExpectedPolicyRev        uint64 `json:"-"`
	ExpectedScoresRev        uint64 `json:"-"`
	ExpectedRunsRev          uint64 `json:"-"`
	ExpectedSourceGeneration uint64 `json:"-"`
	// PreCommitCheck, when set, runs inside the real deployer lock after all
	// earlier work in Publish has acquired the lock and before any config temp
	// file, backup, rename or dae reload. A non-empty return defers cleanly
	// with zero writes and zero reloads.
	PreCommitCheck func() string `json:"-"`
	// FinalCommitCheck, when set, runs in the local path after the final target
	// existence/SHA-256 re-read and immediately before backup/rename. It must be
	// pure in-memory (no slow callbacks or live-group provider queries). A
	// non-empty return defers cleanly without backup/rename/reload; pre-commit
	// temp validation writes may already have occurred before this final check.
	FinalCommitCheck func() string `json:"-"`
}

type PublishResult struct {
	OK             bool         `json:"ok"`
	Mode           string       `json:"mode"`
	ConfigMode     string       `json:"config_mode,omitempty"`
	Trigger        string       `json:"trigger,omitempty"`
	RolledBack     bool         `json:"rolled_back,omitempty"`
	NewLiveSHA     string       `json:"new_live_sha,omitempty"`
	PrevSHA        string       `json:"prev_sha,omitempty"`
	Message        string       `json:"message"`
	DeferredReason string       `json:"deferred_reason,omitempty"`
	Steps          []StepResult `json:"steps,omitempty"`
	At             string       `json:"at"`
}

type StudioState struct {
	LastAutoPublishAt     string         `json:"last_auto_publish_at,omitempty"`
	AutoPaused            bool           `json:"auto_paused"`
	AutoPauseReason       string         `json:"auto_pause_reason,omitempty"`
	PublishDeferredReason string         `json:"publish_deferred_reason,omitempty"`
	LastDeploy            *PublishResult `json:"last_deploy,omitempty"`
	// AutoPauseEpoch increments under StateStore's mutex whenever pause state
	// or its reason changes. Auto-publish compare-and-updates against the epoch
	// observed when its final gate passed, so a concurrent pause is never
	// cleared or overwritten.
	AutoPauseEpoch uint64 `json:"-"`
}

type CandidateReport struct {
	AIReview           *AIReview                     `json:"ai_review,omitempty"`
	CertMode           string                        `json:"cert_mode,omitempty"`
	InsecureTLS        bool                          `json:"insecure_tls,omitempty"`
	Revision           string                        `json:"revision"`
	GeneratedAt        string                        `json:"generated_at"`
	ConfigMode         string                        `json:"config_mode"` // "fresh_managed" | "existing_layered"
	PublishMode        string                        `json:"publish_mode"`
	AutoPaused         bool                          `json:"auto_paused"`
	AutoPauseReason    string                        `json:"auto_pause_reason,omitempty"`
	LastAutoPublishAt  string                        `json:"last_auto_publish_at,omitempty"`
	CooldownHours      int                           `json:"cooldown_hours"`
	HasChanges         bool                          `json:"has_changes"`
	CustomRuleCount    int                           `json:"custom_rule_count"`
	CustomRulesChanged bool                          `json:"custom_rules_changed"`
	CustomGroupCount   int                           `json:"custom_group_count"`
	DeployReady        bool                          `json:"deploy_ready"`
	DeployBlockMsg     string                        `json:"deploy_block_msg,omitempty"`
	LintPassed         int                           `json:"lint_passed"`
	LintTotal          int                           `json:"lint_total"`
	LintChecks         []LintCheck                   `json:"lint_checks"`
	Rollback           RollbackInfo                  `json:"rollback"`
	Recommendations    []quality.GroupRecommendation `json:"recommendations"`
	GroupDiffs         []GroupDiff                   `json:"group_diffs"`
	LastDeploy         *PublishResult                `json:"last_deploy,omitempty"`
	StarterPreview     string                        `json:"starter_preview,omitempty"`
	NodeCount          int                           `json:"node_count"`
	PinnedAINodes      []string                      `json:"pinned_ai_nodes"`
}

type CustomRule struct {
	ID        string `json:"id"`
	Enabled   bool   `json:"enabled"`
	MatchType string `json:"match_type"` // "domain_suffix"|"domain_full"|"domain_keyword"|"geosite"|"dip"|"sip"|"dport"|"raw"
	Value     string `json:"value"`
	Action    string `json:"action"` // "direct"|"must_direct"|"block"|<group_name>
	Comment   string `json:"comment,omitempty"`
}

type CustomGroup struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Policy           string   `json:"policy"` // "min_moving_avg"|"min"|"min_avg10"|"fixed(0)"|"random"
	Mode             string   `json:"mode"`   // "auto"|"manual"
	ManualNodes      []string `json:"manual_nodes,omitempty"`
	IncludeCountries []string `json:"include_countries,omitempty"`
	ExcludeCountries []string `json:"exclude_countries,omitempty"`
	RequireAI        bool     `json:"require_ai"`
	RequireStream    bool     `json:"require_stream"`
	MaxNodes         int      `json:"max_nodes"`
	MinNodes         int      `json:"min_nodes"`
	PinnedNodes      []string `json:"pinned_nodes,omitempty"`
}

type GeoDataFileInfo struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	RealPath  string `json:"real_path,omitempty"`
	Exists    bool   `json:"exists"`
	SizeBytes int64  `json:"size_bytes"`
	ModTime   string `json:"mod_time,omitempty"`
	SHA12     string `json:"sha12,omitempty"`
}

type GeoDataConfig struct {
	AutoUpdate   bool   `json:"auto_update"`
	IntervalDays int    `json:"interval_days"`
	Mirror       string `json:"mirror"`
	Source       string `json:"source"`
	LastUpdated  string `json:"last_updated,omitempty"`
	LastError    string `json:"last_error,omitempty"`
}

type GeoDataStatus struct {
	Files     []GeoDataFileInfo `json:"files"`
	Config    GeoDataConfig     `json:"config"`
	CanUpdate bool              `json:"can_update"`
	Updating  bool              `json:"updating"`
	Detail    string            `json:"detail,omitempty"`
}

type RulesBundle struct {
	CustomRules  []CustomRule  `json:"custom_rules"`
	CustomGroups []CustomGroup `json:"custom_groups"`
	GeoData      GeoDataConfig `json:"geodata"`
}
