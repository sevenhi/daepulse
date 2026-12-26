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
	Group   string   `json:"group"`
	Kept    []string `json:"kept,omitempty"`
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Pinned  []string `json:"pinned,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
	Reason  string   `json:"reason,omitempty"`
}

type RollbackInfo struct {
	Mode          string `json:"mode"`  // "readonly" | "local" | "ssh_manager"
	State         string `json:"state"` // "SYNCED" | "STALE" | "UNVERIFIED" | "FRESH_READY" | "READONLY" | "ERROR"
	LiveSHA       string `json:"live_sha,omitempty"`
	PrevSHA       string `json:"prev_sha,omitempty"`
	DeployEnabled bool   `json:"deploy_enabled"`
	Detail        string `json:"detail"`
}

type DeployPayload struct {
	ConfigMode      string
	Trigger         string // "manual" | "auto_safe"
	FullConfig      string
	RedactedPreview string
	PinnedAINodes   []string
	ExpectedLiveSHA string
}

type PublishResult struct {
	OK         bool         `json:"ok"`
	Mode       string       `json:"mode"`
	ConfigMode string       `json:"config_mode,omitempty"`
	Trigger    string       `json:"trigger,omitempty"`
	RolledBack bool         `json:"rolled_back,omitempty"`
	NewLiveSHA string       `json:"new_live_sha,omitempty"`
	PrevSHA    string       `json:"prev_sha,omitempty"`
	Message    string       `json:"message"`
	Steps      []StepResult `json:"steps,omitempty"`
	At         string       `json:"at"`
}

type StudioState struct {
	LastAutoPublishAt string         `json:"last_auto_publish_at,omitempty"`
	AutoPaused        bool           `json:"auto_paused"`
	AutoPauseReason   string         `json:"auto_pause_reason,omitempty"`
	LastDeploy        *PublishResult `json:"last_deploy,omitempty"`
}

type CandidateReport struct {
	GeneratedAt       string                        `json:"generated_at"`
	ConfigMode        string                        `json:"config_mode"` // "fresh_managed" | "existing_layered"
	PublishMode       string                        `json:"publish_mode"`
	AutoPaused        bool                          `json:"auto_paused"`
	AutoPauseReason   string                        `json:"auto_pause_reason,omitempty"`
	LastAutoPublishAt string                        `json:"last_auto_publish_at,omitempty"`
	CooldownHours     int                           `json:"cooldown_hours"`
	HasChanges        bool                          `json:"has_changes"`
	DeployReady       bool                          `json:"deploy_ready"`
	DeployBlockMsg    string                        `json:"deploy_block_msg,omitempty"`
	LintPassed        int                           `json:"lint_passed"`
	LintTotal         int                           `json:"lint_total"`
	LintChecks        []LintCheck                   `json:"lint_checks"`
	Rollback          RollbackInfo                  `json:"rollback"`
	Recommendations   []quality.GroupRecommendation `json:"recommendations"`
	GroupDiffs        []GroupDiff                   `json:"group_diffs"`
	LastDeploy        *PublishResult                `json:"last_deploy,omitempty"`
	StarterPreview    string                        `json:"starter_preview,omitempty"`
	NodeCount         int                           `json:"node_count"`
	PinnedAINodes     []string                      `json:"pinned_ai_nodes"`
}
