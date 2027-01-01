package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
)

var (
	cstLoc    = time.FixedZone("CST", 8*3600)
	hexNodeRe = regexp.MustCompile(`^n_[0-9a-f]+$`)
	backupRe  = regexp.MustCompile(`^\d{8}-\d{6}$`)
	siteMap   = map[string]string{
		"gemini.google.com/":                 "gemini",
		"daily-cloudcode-pa.googleapis.com/": "agy",
		"www.gstatic.com/generate_204":       "gstatic",
		"www.baidu.com/":                     "control",
		"chatgpt.com/":                       "chatgpt",
		"api.openai.com/v1/models":           "openai_api",
		"auth.openai.com/":                   "openai_auth",
		"www.google.com/generate_204":        "google",
	}
	ExpectedTargets = map[string]int{
		"chatgpt":     200,
		"openai_api":  401,
		"openai_auth": 200,
		"google":      204,
		"control":     200,
		"gemini":      200,
		"agy":         404,
		"gstatic":     204,
	}
)

type Adapter struct {
	previous   map[string]counters
	cfg        config.TelemetryConfig
	dataDir    string
	dae        *dae.Client
	rcMu       sync.RWMutex
	rc         RuntimeConfig
	snapMu     sync.Mutex
	refreshMu  sync.Mutex
	refreshing bool
	stopCh     chan struct{}
	resetCh    chan struct{}
	stopped    bool
	wg         sync.WaitGroup
}

type AdapterOption func(*Adapter)

func WithDataDir(dir string) AdapterOption {
	return func(a *Adapter) { a.dataDir = dir }
}

func WithDAEClient(cli *dae.Client) AdapterOption {
	return func(a *Adapter) { a.dae = cli }
}

func NewAdapter(cfg config.TelemetryConfig, opts ...AdapterOption) *Adapter {
	a := &Adapter{
		cfg:     cfg,
		stopCh:  make(chan struct{}),
		resetCh: make(chan struct{}, 1),
	}
	for _, fn := range opts {
		fn(a)
	}
	a.rc = a.loadRuntimeConfig()
	return a
}

func (a *Adapter) reportsDir() string {
	if !a.cfg.Enabled || a.cfg.ReportsDir == "" {
		return ""
	}
	if fi, err := os.Stat(a.cfg.ReportsDir); err == nil && fi.IsDir() {
		return a.cfg.ReportsDir
	}
	return ""
}

func (a *Adapter) IsAvailable() bool {
	if a.reportsDir() != "" {
		return true
	}
	return a.RuntimeConfig().Enabled
}

func readJSON(path string) map[string]any {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func parseMillis(s string) (int64, bool) {
	layouts := []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999", "2006-01-02T15:04:05"}
	for _, lay := range layouts {
		if t, err := time.Parse(lay, s); err == nil {
			if lay == layouts[2] || lay == layouts[3] {
				t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), cstLoc)
			}
			return t.UnixMilli(), true
		}
	}
	return 0, false
}

func cleanFields(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		out[k] = config.RedactText(m[k], true, 320)
	}
	return out
}

func (a *Adapter) loadSnapshots(rdir string, nodeResolver func(string) string) []map[string]any {
	matches, _ := filepath.Glob(filepath.Join(rdir, "check-*.json"))
	sort.Strings(matches)
	if len(matches) > 1100 {
		matches = matches[len(matches)-1100:]
	}
	snaps := []map[string]any{}
	for _, fp := range matches {
		s := readJSON(fp)
		if s == nil {
			continue
		}
		atMs, ok := parseMillis(fmt.Sprint(s["at"]))
		if !ok {
			continue
		}
		lan, ok := s["lan"].(map[string]any)
		if !ok {
			continue
		}
		sinceMs := atMs
		if sv, ok := s["since"].(string); ok {
			if ms, ok := parseMillis(sv); ok {
				sinceMs = ms
			}
		}
		groups := []map[string]any{}
		if gl, ok := lan["groups"].([]any); ok {
			for _, gi := range gl {
				g, ok := gi.(map[string]any)
				if !ok {
					continue
				}
				sel, _ := g["selection"].(map[string]any)
				resolve := func(proto string) string {
					val, _ := sel[proto+"_member_id"].(string)
					if val == "" {
						return "—"
					}
					if nodeResolver != nil {
						if r := nodeResolver(val); r != "" && r != val {
							return config.RedactString(r, true, 120)
						}
					}
					if hexNodeRe.MatchString(val) && len(val) > 9 {
						return val[:9]
					}
					return config.RedactString(val, true, 120)
				}
				groups = append(groups, map[string]any{
					"name":         config.RedactText(g["name"], true, 80),
					"member_count": g["member_count"],
					"tcp":          resolve("tcp"),
					"udp":          resolve("udp"),
				})
			}
		}
		sites := []map[string]any{}
		if hm, ok := s["https"].(map[string]any); ok {
			keys := make([]string, 0, len(hm))
			for k := range hm {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, host := range keys {
				info, ok := hm[host].(map[string]any)
				if !ok {
					continue
				}
				sites = append(sites, map[string]any{
					"host":     config.RedactText(host, true, 120),
					"code":     info["code"],
					"ms":       info["ms"],
					"expected": info["expected"],
				})
			}
		}
		dnsMap, _ := lan["dns"].(map[string]any)
		appMap, _ := s["app"].(map[string]any)
		sampleMap, _ := s["samples"].(map[string]any)
		snaps = append(snaps, map[string]any{
			"at":     atMs,
			"since":  sinceMs,
			"groups": groups,
			"lan":    cleanFields(lan, "available_mb", "conn_pct", "google_rule", "v6_route"),
			"dns": map[string]bool{
				"PTR": dnsMap["PTR"] == true,
				"TCP": dnsMap["TCP"] == true,
				"UDP": dnsMap["UDP"] == true,
			},
			"app":    cleanFields(appMap, "agy_requests", "agy_after", "agy_last_error", "agy_latest", "codex_retry", "codex_region", "codex_rows"),
			"sites":  sites,
			"sample": cleanFields(sampleMap, "done", "planned", "continuous", "latest", "source"),
		})
	}
	return snaps
}

func (a *Adapter) backupNote(rdir string, now time.Time) string {
	b := readJSON(filepath.Join(rdir, "backup.json"))
	ct := fmt.Sprint(b["verified"])
	if backupRe.MatchString(ct) {
		if t, err := time.ParseInLocation("20060102-150405", ct, cstLoc); err == nil {
			flag := "读回校验通过"
			if now.Sub(t) > 26*time.Hour {
				flag = "超过 26 小时未校验"
			}
			return fmt.Sprintf("NAS 加密备份 · %s · %s · %d 个文件", flag, t.Format("01-02 15:04"), config.ToInt64(b["files"], 0))
		}
	}
	return "暂无备份校验记录"
}

func (a *Adapter) GetSummary(nodeResolver func(string) string) map[string]any {
	rdir := a.reportsDir()
	if rdir == "" {
		return a.builtinSummary(nodeResolver)
	}
	now := time.Now().In(cstLoc)
	checks := a.loadSnapshots(rdir, nodeResolver)

	lastFailed := false
	if b, err := os.ReadFile(filepath.Join(rdir, ".last-attempt")); err == nil {
		lastFailed = strings.TrimSpace(string(b)) == "failed"
	}

	var peakNote any
	if pm := readJSON(filepath.Join(rdir, "peak.json")); pm != nil {
		peakNote = config.RedactText(pm["summary"], true, 320)
	}
	var sgPeak any
	if matches, _ := filepath.Glob(filepath.Join(rdir, "sg-peak-*.json")); len(matches) > 0 {
		sort.Strings(matches)
		if sm := readJSON(matches[len(matches)-1]); sm != nil {
			sgPeak = config.RedactText(sm["summary"], true, 320)
		}
	}

	aiHist := []map[string]any{}
	for _, chk := range checks {
		if gs, ok := chk["groups"].([]map[string]any); ok {
			for _, g := range gs {
				if g["name"] == "ai_service" {
					aiHist = append(aiHist, map[string]any{"at": chk["at"], "tcp": g["tcp"], "udp": g["udp"]})
				}
			}
		}
	}
	if len(aiHist) > 80 {
		aiHist = aiHist[len(aiHist)-80:]
	}

	var current any
	if len(checks) > 0 {
		current = checks[len(checks)-1]
	}

	return map[string]any{
		"enabled":             true,
		"available":           len(checks) > 0,
		"builtin":             false,
		"can_toggle":          false,
		"generated_at":        now.UnixMilli(),
		"snapshot_count":      len(checks),
		"current":             current,
		"last_attempt_failed": lastFailed,
		"backup":              a.backupNote(rdir, now),
		"peak":                peakNote,
		"sg_peak":             sgPeak,
		"ai_history":          aiHist,
		"expected":            ExpectedTargets,
	}
}

func (a *Adapter) GetProbes() map[string]any {
	rdir := a.reportsDir()
	if rdir == "" {
		return a.builtinProbes()
	}
	now := time.Now().In(cstLoc)
	cutoff := now.UnixMilli() - 7*86400000
	checks := a.loadSnapshots(rdir, nil)

	type key struct {
		at      int64
		service string
	}
	rows := map[key]map[string]any{}

	if a.cfg.Phase2Root != "" {
		for i := 0; i < 8; i++ {
			day := now.AddDate(0, 0, -i).Format("2006-01-02")
			fp := filepath.Join(a.cfg.Phase2Root, "phase2-"+day, "openai", "openai.jsonl")
			f, err := os.Open(fp)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				var r map[string]any
				if json.Unmarshal(sc.Bytes(), &r) != nil {
					continue
				}
				name, _ := r["target"].(string)
				if _, ok := ExpectedTargets[name]; !ok {
					continue
				}
				ts, ok := parseMillis(fmt.Sprint(r["at_utc"]))
				if !ok || ts < cutoff {
					continue
				}
				ms, _ := config.ToFloat64(r["total_ms"])
				rows[key{ts, name}] = map[string]any{
					"at":      ts,
					"service": name,
					"ms":      int64(ms + 0.5),
					"code":    config.ToInt64(r["http_code"], 0),
				}
			}
			f.Close()
		}
	}

	for _, chk := range checks {
		ts, _ := chk["at"].(int64)
		if ts < cutoff {
			continue
		}
		sampleMap, _ := chk["sample"].(map[string]any)
		isLocal := sampleMap["source"] == "local"
		if sites, ok := chk["sites"].([]map[string]any); ok {
			for _, st := range sites {
				host := fmt.Sprint(st["host"])
				name, ok := siteMap[host]
				if !ok {
					continue
				}
				if name == "gemini" || name == "agy" || name == "gstatic" || isLocal {
					rows[key{ts, name}] = map[string]any{
						"at":      ts,
						"service": name,
						"ms":      config.ToInt64(st["ms"], 0),
						"code":    config.ToInt64(st["code"], 0),
					}
				}
			}
		}
	}

	out := make([]map[string]any, 0, len(rows))
	for _, v := range rows {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		ai, aj := out[i]["at"].(int64), out[j]["at"].(int64)
		if ai != aj {
			return ai < aj
		}
		return fmt.Sprint(out[i]["service"]) < fmt.Sprint(out[j]["service"])
	})

	var since any
	if len(checks) > 0 {
		since = checks[len(checks)-1]["since"]
	}
	return map[string]any{
		"enabled":      true,
		"generated_at": now.UnixMilli(),
		"since":        since,
		"expected":     ExpectedTargets,
		"probes":       out,
	}
}

func (a *Adapter) TriggerRefresh(ctx context.Context) map[string]any {
	if len(a.cfg.RefreshCmd) == 0 {
		if a.reportsDir() == "" && a.RuntimeConfig().Enabled {
			if err := a.RunBuiltinCheck(ctx); err != nil {
				return map[string]any{"ok": false, "message": err.Error()}
			}
			return map[string]any{"ok": true, "message": "巡检已完成"}
		}
		return map[string]any{"ok": false, "error": "refresh_cmd is not configured"}
	}
	a.refreshMu.Lock()
	if a.refreshing {
		a.refreshMu.Unlock()
		return map[string]any{"ok": false, "error": "refresh already in progress"}
	}
	a.refreshing = true
	cmdArgs := append([]string(nil), a.cfg.RefreshCmd...)
	a.refreshMu.Unlock()

	defer func() {
		a.refreshMu.Lock()
		a.refreshing = false
		a.refreshMu.Unlock()
	}()

	rctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(rctx, cmdArgs[0], cmdArgs[1:]...)
	out, err := cmd.CombinedOutput()
	msg := config.RedactString(strings.TrimSpace(string(out)), true, 240)
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return map[string]any{"ok": false, "message": msg}
	}
	if msg == "" {
		msg = "Refreshed"
	}
	return map[string]any{"ok": true, "message": msg}
}
