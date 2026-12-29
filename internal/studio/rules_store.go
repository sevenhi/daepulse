package studio

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var (
	identRe            = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`)
	dportValRe         = regexp.MustCompile(`^[0-9,\s-]+$`)
	reservedGroupNames = map[string]bool{
		"direct":      true,
		"must_direct": true,
		"block":       true,
		"proxy":       true,
		"ai_service":  true,
		"streaming":   true,
		"download":    true,
	}
	validPolicies = map[string]bool{
		"min_moving_avg": true,
		"min":            true,
		"min_avg10":      true,
		"fixed(0)":       true,
		"random":         true,
	}
)

func DefaultGeoDataConfig() GeoDataConfig {
	return GeoDataConfig{
		AutoUpdate:   false,
		IntervalDays: 7,
		Mirror:       "auto",
		Source:       "Loyalsoldier/v2ray-rules-dat",
	}
}

func newShortID(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func normalizeGeoConfig(cfg GeoDataConfig) GeoDataConfig {
	if cfg.IntervalDays < 1 || cfg.IntervalDays > 90 {
		cfg.IntervalDays = 7
	}
	if strings.TrimSpace(cfg.Mirror) == "" {
		cfg.Mirror = "auto"
	}
	if strings.TrimSpace(cfg.Source) == "" {
		cfg.Source = "Loyalsoldier/v2ray-rules-dat"
	}
	return cfg
}

// RulesStore persists user custom routing rules, custom groups, and GeoData update settings
// atomically with 0600 permissions under <dataDir>/studio/rules.json.
type RulesStore struct {
	mu     sync.RWMutex
	path   string
	bundle RulesBundle
}

func OpenRulesStore(dataDir string) *RulesStore {
	rs := &RulesStore{
		bundle: RulesBundle{
			CustomRules:  []CustomRule{},
			CustomGroups: []CustomGroup{},
			GeoData:      DefaultGeoDataConfig(),
		},
	}
	if dataDir == "" {
		return rs
	}
	dir := filepath.Join(dataDir, "studio")
	_ = os.MkdirAll(dir, 0o700)
	rs.path = filepath.Join(dir, "rules.json")
	if raw, err := os.ReadFile(rs.path); err == nil {
		var b RulesBundle
		if json.Unmarshal(raw, &b) == nil {
			if b.CustomRules == nil {
				b.CustomRules = []CustomRule{}
			}
			if b.CustomGroups == nil {
				b.CustomGroups = []CustomGroup{}
			}
			b.GeoData = normalizeGeoConfig(b.GeoData)
			rs.bundle = b
		}
	}
	return rs
}

func (rs *RulesStore) Get() RulesBundle {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	cp := RulesBundle{
		CustomRules:  make([]CustomRule, len(rs.bundle.CustomRules)),
		CustomGroups: make([]CustomGroup, len(rs.bundle.CustomGroups)),
		GeoData:      rs.bundle.GeoData,
	}
	copy(cp.CustomRules, rs.bundle.CustomRules)
	for i, g := range rs.bundle.CustomGroups {
		g.ManualNodes = append([]string(nil), g.ManualNodes...)
		g.IncludeCountries = append([]string(nil), g.IncludeCountries...)
		g.ExcludeCountries = append([]string(nil), g.ExcludeCountries...)
		g.PinnedNodes = append([]string(nil), g.PinnedNodes...)
		cp.CustomGroups[i] = g
	}
	return cp
}

func (rs *RulesStore) saveLocked() error {
	if rs.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(rs.bundle, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(rs.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rules-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, rs.path)
}

func (rs *RulesStore) SaveRules(rules []CustomRule) error {
	cleaned := make([]CustomRule, 0, len(rules))
	for _, r := range rules {
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			r.ID = newShortID("rule")
		}
		r.MatchType = strings.TrimSpace(r.MatchType)
		r.Value = strings.TrimSpace(r.Value)
		r.Action = strings.TrimSpace(r.Action)
		r.Comment = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(r.Comment, "\r", " "), "\n", " "))
		if _, err := ValidateAndRenderRule(r); err != nil {
			return err
		}
		cleaned = append(cleaned, r)
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	old := rs.bundle.CustomRules
	rs.bundle.CustomRules = cleaned
	if err := rs.saveLocked(); err != nil {
		rs.bundle.CustomRules = old
		return err
	}
	return nil
}

func (rs *RulesStore) SaveGroups(groups []CustomGroup) error {
	cleaned := make([]CustomGroup, 0, len(groups))
	seen := map[string]bool{}
	for _, g := range groups {
		ng, err := ValidateCustomGroup(g)
		if err != nil {
			return err
		}
		if seen[ng.Name] {
			return fmt.Errorf("自定义分组名称重复: %s", ng.Name)
		}
		seen[ng.Name] = true
		cleaned = append(cleaned, ng)
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for _, old := range rs.bundle.CustomGroups {
		if seen[old.Name] {
			continue
		}
		for _, rule := range rs.bundle.CustomRules {
			line, _ := ValidateAndRenderRule(rule)
			_, target, _ := strings.Cut(line, "->")
			if strings.TrimSpace(target) == old.Name {
				return fmt.Errorf("规则仍引用 %s，请先移除引用", old.Name)
			}
		}
	}
	old := rs.bundle.CustomGroups
	rs.bundle.CustomGroups = cleaned
	if err := rs.saveLocked(); err != nil {
		rs.bundle.CustomGroups = old
		return err
	}
	return nil
}

func (rs *RulesStore) SaveGeoConfig(cfg GeoDataConfig) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	// Preserve status timestamps unless explicitly reset
	prev := rs.bundle.GeoData
	next := normalizeGeoConfig(cfg)
	if next.LastUpdated == "" {
		next.LastUpdated = prev.LastUpdated
	}
	if next.LastError == "" {
		next.LastError = prev.LastError
	}
	rs.bundle.GeoData = next
	return rs.saveLocked()
}

func (rs *RulesStore) UpdateGeoStatus(lastUpdated, lastErr string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if lastUpdated != "" {
		rs.bundle.GeoData.LastUpdated = lastUpdated
	}
	rs.bundle.GeoData.LastError = lastErr
	return rs.saveLocked()
}

func splitCleanTokens(val string) []string {
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func sanitizeCountries(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, item := range in {
		cc := strings.ToUpper(strings.TrimSpace(item))
		if cc != "" && !seen[cc] {
			seen[cc] = true
			out = append(out, cc)
		}
	}
	return out
}

func sanitizeNames(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, item := range in {
		n := strings.TrimSpace(item)
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// ValidateAndRenderRule validates a CustomRule strictly and renders it to a single DAE routing rule line.
func ValidateAndRenderRule(r CustomRule) (string, error) {
	mt := strings.TrimSpace(r.MatchType)
	val := strings.TrimSpace(r.Value)
	act := strings.TrimSpace(r.Action)

	if strings.Contains(val, "daepulse:") || strings.Contains(r.Comment, "daepulse:") {
		return "", fmt.Errorf("规则不能包含保留标记")
	}
	if strings.ContainsAny(val, "\r\n{}") {
		return "", fmt.Errorf("规则内容不能包含换行或花括号")
	}
	if val == "" {
		return "", fmt.Errorf("规则匹配值不能为空")
	}

	if mt == "raw" {
		if len(val) > 512 {
			return "", fmt.Errorf("原生规则长度不能超过 512 字符")
		}
		if !strings.Contains(val, "->") {
			return "", fmt.Errorf("原生规则必须包含 -> 动作分隔符")
		}
		return val, nil
	}

	if strings.Contains(val, "#") {
		return "", fmt.Errorf("结构化规则内容不能包含 # 注释符号")
	}
	if !identRe.MatchString(act) {
		return "", fmt.Errorf("无效的目标动作或分组名: %q", act)
	}

	tokens := splitCleanTokens(val)
	if len(tokens) == 0 {
		return "", fmt.Errorf("规则匹配值不能为空")
	}

	switch mt {
	case "domain_suffix":
		items := make([]string, len(tokens))
		for i, t := range tokens {
			items[i] = "suffix: " + t
		}
		return fmt.Sprintf("domain(%s) -> %s", strings.Join(items, ", "), act), nil
	case "domain_full":
		items := make([]string, len(tokens))
		for i, t := range tokens {
			items[i] = "full: " + t
		}
		return fmt.Sprintf("domain(%s) -> %s", strings.Join(items, ", "), act), nil
	case "domain_keyword":
		items := make([]string, len(tokens))
		for i, t := range tokens {
			items[i] = "keyword: " + t
		}
		return fmt.Sprintf("domain(%s) -> %s", strings.Join(items, ", "), act), nil
	case "geosite":
		items := make([]string, len(tokens))
		for i, t := range tokens {
			items[i] = "geosite: " + t
		}
		return fmt.Sprintf("domain(%s) -> %s", strings.Join(items, ", "), act), nil
	case "dip":
		return fmt.Sprintf("dip(%s) -> %s", strings.Join(tokens, ", "), act), nil
	case "sip":
		return fmt.Sprintf("sip(%s) -> %s", strings.Join(tokens, ", "), act), nil
	case "dport":
		if !dportValRe.MatchString(val) {
			return "", fmt.Errorf("端口规则仅支持数字、连字符和逗号")
		}
		return fmt.Sprintf("dport(%s) -> %s", strings.Join(tokens, ", "), act), nil
	default:
		return "", fmt.Errorf("不支持的规则匹配类型: %q", mt)
	}
}

// ValidateCustomGroup normalizes and validates a user-defined group configuration.
func ValidateCustomGroup(g CustomGroup) (CustomGroup, error) {
	g.ID = strings.TrimSpace(g.ID)
	if g.ID == "" {
		g.ID = newShortID("grp")
	}
	g.Name = strings.TrimSpace(g.Name)
	if !identRe.MatchString(g.Name) {
		return g, fmt.Errorf("分组名必须以字母开头，仅支持字母/数字/下划线/短横线 (最长32位): %q", g.Name)
	}
	if reservedGroupNames[strings.ToLower(g.Name)] {
		return g, fmt.Errorf("分组名 %q 为内置保留名称，请更换名称", g.Name)
	}
	g.Policy = strings.TrimSpace(g.Policy)
	if g.Policy == "" {
		g.Policy = "min_moving_avg"
	}
	if !validPolicies[g.Policy] {
		return g, fmt.Errorf("不支持的分组策略: %q", g.Policy)
	}
	g.Mode = strings.TrimSpace(g.Mode)
	if g.Mode == "" {
		g.Mode = "auto"
	}
	if g.Mode != "auto" && g.Mode != "manual" {
		return g, fmt.Errorf("分组模式必须是 auto 或 manual")
	}
	g.IncludeCountries = sanitizeCountries(g.IncludeCountries)
	g.ExcludeCountries = sanitizeCountries(g.ExcludeCountries)
	g.ManualNodes = sanitizeNames(g.ManualNodes)
	g.PinnedNodes = sanitizeNames(g.PinnedNodes)
	if g.MaxNodes <= 0 {
		g.MaxNodes = 5
	}
	if g.MaxNodes > 30 {
		g.MaxNodes = 30
	}
	if g.MinNodes <= 0 {
		g.MinNodes = 1
	}
	if g.MinNodes > g.MaxNodes {
		g.MinNodes = g.MaxNodes
	}
	return g, nil
}
