package infra

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

type Adapter struct {
	cfg        config.InfraConfig
	mu         sync.RWMutex
	refreshMu  sync.Mutex
	cache      map[string]any
	cachedAt   time.Time
	cachedISO  string
	refreshing bool
}

func NewAdapter(cfg config.InfraConfig) *Adapter {
	return &Adapter{cfg: cfg}
}

func sanitize(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			lk := strings.ToLower(k)
			if k == "markdown" || strings.Contains(lk, "pass") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "sid") || strings.Contains(lk, "cookie") || strings.Contains(lk, "key") {
				continue
			}
			out[k] = sanitize(val)
		}
		return out
	case []any:
		if len(x) > 100 {
			x = x[:100]
		}
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitize(item)
		}
		return out
	default:
		return config.RedactText(v, true, 240)
	}
}

func (a *Adapter) execute() map[string]any {
	if len(a.cfg.SummaryCmd) == 0 {
		return map[string]any{"enabled": false, "available": false}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, a.cfg.SummaryCmd[0], a.cfg.SummaryCmd[1:]...)
	out, err := cmd.Output()
	if err != nil {
		return map[string]any{"enabled": true, "available": false, "error": "command failed"}
	}
	var raw map[string]any
	if err := json.Unmarshal(out, &raw); err != nil {
		return map[string]any{"enabled": true, "available": false, "error": "invalid JSON output"}
	}
	cleaned, _ := sanitize(raw).(map[string]any)
	cleaned["enabled"] = true
	cleaned["available"] = true
	return cleaned
}

func (a *Adapter) GetHealth(force bool) map[string]any {
	if !a.cfg.Enabled || len(a.cfg.SummaryCmd) == 0 {
		return map[string]any{"enabled": false, "available": false}
	}
	ttl := time.Duration(a.cfg.CacheTTLSeconds) * time.Second
	a.mu.RLock()
	hasCache := a.cache != nil
	fresh := hasCache && time.Since(a.cachedAt) < ttl
	snap := cloneMap(a.cache)
	iso := a.cachedISO
	isRef := a.refreshing
	a.mu.RUnlock()

	if !force && fresh {
		snap["fetched_at"] = iso
		snap["cached"] = true
		return snap
	}
	if !force && hasCache {
		if !isRef {
			go a.refresh()
		}
		snap["fetched_at"] = iso
		snap["cached"] = true
		snap["stale"] = true
		return snap
	}
	return a.refresh()
}

func (a *Adapter) refresh() map[string]any {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()

	a.mu.Lock()
	a.refreshing = true
	a.mu.Unlock()

	res := a.execute()
	iso := time.Now().UTC().Format(time.RFC3339)

	a.mu.Lock()
	if res["available"] == true || a.cache == nil {
		a.cache = res
		a.cachedAt = time.Now()
		a.cachedISO = iso
	}
	out := cloneMap(a.cache)
	cachedISO := a.cachedISO
	a.refreshing = false
	a.mu.Unlock()

	out["fetched_at"] = cachedISO
	out["cached"] = false
	return out
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}
