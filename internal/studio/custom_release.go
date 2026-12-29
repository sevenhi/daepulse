package studio

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/quality"
)

func markerContents(text, start, end string) (string, error) {
	if !strings.Contains(text, start) && !strings.Contains(text, end) {
		return "", nil
	}
	if strings.Count(text, start) != 1 || strings.Count(text, end) != 1 || strings.Index(text, start) > strings.Index(text, end) {
		return "", fmt.Errorf("托管标记异常，请检查配置")
	}
	return strings.TrimSpace(text[strings.Index(text, start)+len(start) : strings.Index(text, end)]), nil
}

func (s *Service) customPatch(ctx context.Context, live string, sections []string) (string, []string, error) {
	cfg := live
	bundle := s.rules.Get()
	var diff []string
	for _, section := range sections {
		if section != "customRules" && section != "customGroups" {
			return "", nil, fmt.Errorf("自定义内容必须独立审查")
		}
	}
	for _, key := range []string{"customGroups", "customRules"} {
		if !slices.Contains(sections, key) {
			continue
		}
		start, end := customGroupsStart, customGroupsEnd
		if key == "customRules" {
			start, end = customRulesStart, customRulesEnd
		}
		block := "routing"
		if key == "customGroups" {
			block = "group"
		}
		open, close, ok := findBlockBounds(cfg, block)
		if !ok {
			return "", nil, fmt.Errorf("缺少 %s 配置块", block)
		}
		if strings.Contains(cfg, start) && (!strings.Contains(cfg[open:close], start) || !strings.Contains(cfg[open:close], end)) {
			return "", nil, fmt.Errorf("自定义标记不在目标配置块")
		}
		before, err := markerContents(cfg, start, end)
		if err != nil {
			return "", nil, err
		}
		if key == "customGroups" {
			var scores []quality.NodeScore
			if s.quality != nil && s.subs != nil && slices.ContainsFunc(bundle.CustomGroups, func(g CustomGroup) bool { return g.Mode == "auto" }) {
				nodes, e := s.subs.CachedNodes()
				if e != nil {
					return "", nil, fmt.Errorf("无法核对订阅身份")
				}
				scores = verifiedScores(s.quality.Store(), live, nodes, time.Now())
			}
			var ds []GroupDiff
			cfg, ds, _, err = PatchCustomGroups(cfg, bundle.CustomGroups, scores)
			if err != nil {
				return "", nil, err
			}
			if len(ds) != len(bundle.CustomGroups) {
				return "", nil, fmt.Errorf("部分自定义分组无效")
			}
			for i, d := range ds {
				g := bundle.CustomGroups[i]
				if len(d.Skipped) > 0 || len(d.Added)+len(d.Pinned) < max(1, g.MinNodes) {
					return "", nil, fmt.Errorf("%s 缺少已核实的节点，保留现有配置", d.Group)
				}
				if g.Mode == "auto" && g.RequireAI {
					for _, name := range append(slices.Clone(d.Added), d.Pinned...) {
						if !slices.ContainsFunc(scores, func(n quality.NodeScore) bool {
							return n.Name == name && n.AIReady && n.BusinessReady && n.GroupScores["ai_service"] > 0
						}) {
							return "", nil, fmt.Errorf("%s 缺少 AI 业务验证", name)
						}
					}
				}
			}
		} else {
			seen := map[string]bool{}
			for _, r := range bundle.CustomRules {
				if !r.Enabled {
					continue
				}
				line, e := ValidateAndRenderRule(r)
				if e != nil {
					return "", nil, e
				}
				cond, target, _ := strings.Cut(line, "->")
				cond = strings.TrimSpace(cond)
				target = strings.TrimSpace(target)
				if seen[cond] {
					return "", nil, fmt.Errorf("存在重复匹配条件，请检查顺序和出口")
				}
				seen[cond] = true
				if !slices.Contains([]string{"direct", "must_direct", "block"}, target) {
					a, b, ok := findBlockBounds(cfg, "group")
					if !ok {
						return "", nil, fmt.Errorf("缺少目标分组")
					}
					if _, _, ok = findNestedBlockBounds(cfg[a+1:b], target); !ok {
						return "", nil, fmt.Errorf("出口 %s 尚未生效，请同时勾选分组", target)
					}
				}
			}
			cfg, _, _, err = PatchCustomRules(cfg, bundle.CustomRules)
			if err != nil {
				return "", nil, err
			}
		}
		after, err := markerContents(cfg, start, end)
		if err != nil {
			return "", nil, err
		}
		if before != after {
			for _, part := range []struct{ sign, body string }{{"-", before}, {"+", after}} {
				if part.body == "" {
					continue
				}
				for _, line := range strings.Split(part.body, "\n") {
					if strings.Contains(line, "://") {
						return "", nil, fmt.Errorf("托管区包含链接，拒绝输出潜在凭据")
					}
					diff = append(diff, part.sign+" "+strings.TrimSpace(line))
				}
			}
		}
	}
	if len(diff) == 0 || cfg == live {
		return "", nil, fmt.Errorf("所选草稿与当前配置一致")
	}
	return cfg, diff, nil
}
