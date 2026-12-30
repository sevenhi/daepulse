package quality

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"
)

const (
	EvidenceTierMonitorStreaming    = "monitor_streaming"
	EvidenceTierBuiltinReachability = "builtin_reachability"
	BusinessWindowSchema            = 2
	BusinessProbeRules              = "monitor-stream-v1"
	LegacyPeakOffsetSeconds         = 8 * 3600
)

// ProbeRulesForTier returns the tier-specific business window rule set.
// monitor_streaming and builtin_reachability can never share windows/votes.
func ProbeRulesForTier(tier string) string {
	if tier == EvidenceTierBuiltinReachability {
		return BuiltinReachabilityProbeRules
	}
	return BusinessProbeRules
}

// EvidenceCapabilityNote returns the honest capability statement for a tier.
func EvidenceCapabilityNote(tier string) string {
	if tier == EvidenceTierBuiltinReachability {
		return BuiltinReachabilityCapabilityNote
	}
	return "monitor_streaming 需要 daepulse-monitor 提供 5 项 StreamDone 业务验证；仅证明匿名/测试账户业务探测结果，不等于模型调用质量"
}

var loadPolicyLocation = time.LoadLocation

type PolicyLocationResolution struct {
	Location           *time.Location
	PeakLocation       *time.Location
	Timezone           string
	Warning            string
	Legacy             bool
	Valid              bool
	AutoPublishBlocked bool
}

// ResolvePolicyLocation is the single timezone resolver used by scheduling,
// peak-window evaluation, blackout checks and auto-publish decisions.
func ResolvePolicyLocation(policy Policy) PolicyLocationResolution {
	tz := strings.TrimSpace(policy.Timezone)
	if tz == "" {
		legacyPeak := time.FixedZone("legacy-utc8", LegacyPeakOffsetSeconds)
		return PolicyLocationResolution{
			Location:           time.Local,
			PeakLocation:       legacyPeak,
			Timezone:           "legacy-local",
			Warning:            "timezone is unset (legacy policy): preserving system local schedule/blackout and UTC+8 peak semantics; set timezone explicitly (e.g. Asia/Shanghai) before auto-publish",
			Legacy:             true,
			Valid:              false,
			AutoPublishBlocked: true,
		}
	}
	loc, err := loadPolicyLocation(tz)
	if err != nil {
		return PolicyLocationResolution{
			Timezone:           tz,
			Warning:            fmt.Sprintf("timezone %q is invalid or tzdata is unavailable: %v; auto-publish is blocked", tz, err),
			Valid:              false,
			AutoPublishBlocked: true,
		}
	}
	return PolicyLocationResolution{
		Location:           loc,
		PeakLocation:       loc,
		Timezone:           tz,
		Valid:              true,
		AutoPublishBlocked: false,
	}
}

// ResolveEvidenceTier fails closed to strict monitor_streaming semantics for
// missing, legacy or unknown values. builtin_reachability is publishable only
// after the admin explicitly confirms the weaker-evidence disclosure; the
// auto-publish gate separately blocks unconfirmed/unknown raw tiers.
func ResolveEvidenceTier(policy Policy) (string, string) {
	raw := strings.TrimSpace(policy.EvidenceTier)
	switch raw {
	case "":
		return EvidenceTierMonitorStreaming, "evidence_tier is unset (legacy policy): failing closed to strict monitor_streaming semantics"
	case EvidenceTierMonitorStreaming:
		return EvidenceTierMonitorStreaming, ""
	case EvidenceTierBuiltinReachability:
		if policy.EvidenceTierConfirmed {
			return EvidenceTierBuiltinReachability, "evidence_tier=builtin_reachability uses weaker anonymous 5-service reachability evidence only; NOT login, model invocation or streaming (StreamDone=false)"
		}
		return EvidenceTierBuiltinReachability, "evidence_tier=builtin_reachability requires explicit admin acknowledgement of weaker-evidence disclosure (only anonymous reachability; NOT login, model invocation or streaming; StreamDone=false); auto-publish is blocked until confirmed"
	default:
		return EvidenceTierMonitorStreaming, fmt.Sprintf("evidence_tier %q is unknown: auto-publish is blocked and display fails closed to strict monitor_streaming semantics", raw)
	}
}

type businessContext struct {
	EvidenceTier       string
	EvidenceGeneration uint64
	ProbeRules         string
	Location           *time.Location
	PeakLocation       *time.Location
	Timezone           string
	LocationKey        string
	WindowDefinition   string
	ValidLocation      bool
	LegacyLocation     bool
	LocationWarning    string
}

func evidenceGenerationForPolicy(policy Policy) uint64 {
	if policy.EvidenceGeneration == 0 {
		return 1
	}
	return policy.EvidenceGeneration
}

func businessContextForPolicy(policy Policy) businessContext {
	tier, _ := ResolveEvidenceTier(policy)
	res := ResolvePolicyLocation(policy)
	locKey := res.Timezone
	if res.Legacy {
		locKey = "legacy-local|utc8-peak"
	} else if !res.Valid {
		locKey = "invalid|" + strings.TrimSpace(policy.Timezone)
	}
	rules := ProbeRulesForTier(tier)
	gen := evidenceGenerationForPolicy(policy)
	def := fmt.Sprintf("schema=%d;rules=%s;tier=%s;loc=%s;peak=19:30-23:30;spacing=1800;horizon=259200;gen=%d",
		BusinessWindowSchema, rules, tier, locKey, gen)
	return businessContext{
		EvidenceTier:       tier,
		EvidenceGeneration: gen,
		ProbeRules:         rules,
		Location:           res.Location,
		PeakLocation:       res.PeakLocation,
		Timezone:           res.Timezone,
		LocationKey:        locKey,
		WindowDefinition:   def,
		ValidLocation:      res.Valid,
		LegacyLocation:     res.Legacy,
		LocationWarning:    res.Warning,
	}
}

func bindingTag(binding string) string {
	if binding == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("business-binding-v1:" + binding))
	return hex.EncodeToString(sum[:12])
}

// BusinessProvenance returns the non-sensitive provenance fields for a policy
// and node binding, used by persistence/tests and consistency checks.
func BusinessProvenance(policy Policy, binding string) (tier, definition, tag string) {
	ctx := businessContextForPolicy(policy)
	return ctx.EvidenceTier, ctx.WindowDefinition, bindingTag(binding)
}

func windowProvenanceOK(w BusinessWindow, ctx businessContext, binding string) bool {
	if w.Schema != BusinessWindowSchema || w.ProbeRules != ctx.ProbeRules || w.ProbeRules == "" {
		return false
	}
	if w.EvidenceTier != ctx.EvidenceTier || w.WindowDefinition != ctx.WindowDefinition {
		return false
	}
	if w.EvidenceGeneration != 0 && w.EvidenceGeneration != ctx.EvidenceGeneration {
		return false
	}
	tag := bindingTag(binding)
	if tag == "" || w.BindingTag != tag {
		return false
	}
	return true
}

func isPeakTime(t time.Time, loc *time.Location) bool {
	if loc == nil {
		return false
	}
	lt := t.In(loc)
	minutes := lt.Hour()*60 + lt.Minute()
	return minutes >= 19*60+30 && minutes < 23*60+30
}

// PolicyWarnings returns all visible policy warnings (timezone, evidence tier,
// and schedule reachability). It never mutates the policy.
func PolicyWarnings(policy Policy, now time.Time) []string {
	var out []string
	loc := ResolvePolicyLocation(policy)
	if loc.Warning != "" {
		out = append(out, loc.Warning)
	}
	if _, w := ResolveEvidenceTier(policy); w != "" {
		out = append(out, w)
	}
	if policy.Enabled && policy.ScheduleMode != "manual" {
		out = append(out, ValidateScheduleReachability(policy, now)...)
	}
	seen := map[string]bool{}
	dedup := out[:0]
	for _, w := range out {
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		dedup = append(dedup, w)
	}
	return dedup
}

// ValidateScheduleReachability simulates actual scheduled occurrences and
// verifies that three consecutive windows (>=30m apart) including the fixed
// 19:30-23:30 peak window are reachable within 72h.
func ValidateScheduleReachability(policy Policy, now time.Time) []string {
	res := ResolvePolicyLocation(policy)
	if !res.Valid && !res.Legacy {
		return nil
	}
	if !policy.Enabled || policy.ScheduleMode == "manual" {
		return nil
	}
	peakLoc := res.PeakLocation
	if peakLoc == nil {
		return []string{"schedule cannot be validated: peak timezone unavailable"}
	}
	first, ok := NextScheduledRun(policy, now)
	if !ok {
		return []string{fmt.Sprintf("schedule %s has no future scheduled run", policy.ScheduleMode)}
	}
	horizonDur := time.Duration(horizon) * time.Second
	occ := []time.Time{first}
	cursor := first
	for i := 0; i < 100; i++ {
		next, ok := NextScheduledRun(policy, cursor)
		if !ok || next.Sub(first) > horizonDur {
			break
		}
		occ = append(occ, next)
		cursor = next
	}
	var sample []string
	for _, t := range occ {
		if len(sample) >= 8 {
			break
		}
		sample = append(sample, t.In(peakLoc).Format("Mon 15:04"))
	}
	if len(occ) < 3 {
		return []string{fmt.Sprintf("schedule %s cannot reach 3 business windows within 72h (found %d; next runs: %s)", policy.ScheduleMode, len(occ), strings.Join(sample, ", "))}
	}
	horizonReach := false
	gapOK := true
	peakOK := false
	for i := 0; i+2 < len(occ); i++ {
		a, b, c := occ[i], occ[i+1], occ[i+2]
		if c.Sub(a) > horizonDur || c.Sub(now) > horizonDur {
			continue
		}
		if b.Sub(a) < time.Duration(spacing)*time.Second || c.Sub(b) < time.Duration(spacing)*time.Second {
			gapOK = false
			continue
		}
		horizonReach = true
		if isPeakTime(a, peakLoc) || isPeakTime(b, peakLoc) || isPeakTime(c, peakLoc) {
			peakOK = true
			break
		}
	}
	if !horizonReach {
		if !gapOK {
			return []string{fmt.Sprintf("schedule %s cannot satisfy 3 consecutive windows >=30m apart within 72h (scheduled runs: %s)", policy.ScheduleMode, strings.Join(sample, ", "))}
		}
		return []string{fmt.Sprintf("schedule %s cannot reach 3 business windows within 72h (scheduled runs: %s)", policy.ScheduleMode, strings.Join(sample, ", "))}
	}
	if !peakOK {
		return []string{fmt.Sprintf("schedule %s phase misses peak window 19:30-23:30 (%s) within 72h (scheduled runs: %s); adjust schedule phase/anchor", policy.ScheduleMode, res.Timezone, strings.Join(sample, ", "))}
	}
	return nil
}
