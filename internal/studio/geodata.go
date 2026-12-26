package studio

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
)

const (
	geoIPBaseURL   = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
	geoSiteBaseURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
)

var geoDataNames = []string{"geoip.dat", "geosite.dat"}

var geoMirrorPrefixes = map[string]string{
	"auto":     "auto",
	"gh-proxy": "https://gh-proxy.com/",
	"ghfast":   "https://ghfast.top/",
	"direct":   "",
}

func resolveGeoMirrorCandidates(mirror string) []string {
	m := strings.TrimSpace(mirror)
	if m == "" || m == "auto" {
		return []string{"https://gh-proxy.com/", "https://ghfast.top/", ""}
	}
	if p, ok := geoMirrorPrefixes[m]; ok {
		if p == "auto" {
			return []string{"https://gh-proxy.com/", "https://ghfast.top/", ""}
		}
		return []string{p}
	}
	if strings.HasPrefix(m, "http://") || strings.HasPrefix(m, "https://") {
		if !strings.HasSuffix(m, "/") {
			m += "/"
		}
		return []string{m}
	}
	return []string{"https://gh-proxy.com/", "https://ghfast.top/", ""}
}

// ParseSHA256SumFile extracts the 64-char hex digest from standard sha256sum output.
func ParseSHA256SumFile(text string) (string, error) {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(fields[0]))
		if len(h) == 64 {
			if _, err := hex.DecodeString(h); err == nil {
				return h, nil
			}
		}
	}
	return "", fmt.Errorf("未在 .sha256sum 文件中解析到有效的 SHA-256 摘要")
}

// VerifyFileSHA256 returns the actual lowercase SHA-256 hex if it matches expected (case-insensitive).
func VerifyFileSHA256(path, expectedHex string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	exp := strings.ToLower(strings.TrimSpace(expectedHex))
	if exp != "" && actual != exp {
		return actual, fmt.Errorf("SHA-256 校验失败: 期望 %s, 实际 %s", short12(exp), short12(actual))
	}
	return actual, nil
}

type GeoDataManager struct {
	mu       sync.Mutex
	updating bool
	cfg      config.StudioConfig
	rules    *RulesStore
	quality  *quality.Manager
	dep      *commandDeployer
	stopCh   chan struct{}
	stopped  bool
}

func NewGeoDataManager(cfg config.StudioConfig, rules *RulesStore, qm *quality.Manager, dep Deployer) *GeoDataManager {
	cd, _ := dep.(*commandDeployer)
	return &GeoDataManager{
		cfg:     cfg,
		rules:   rules,
		quality: qm,
		dep:     cd,
		stopCh:  make(chan struct{}),
	}
}

func (g *GeoDataManager) canUpdate() bool {
	if g.dep != nil {
		return g.dep.hasTarget()
	}
	return g.cfg.DeployMode == "local" || (g.cfg.DeployMode == "ssh_manager" && len(g.cfg.SSHCommand) > 0)
}

func (g *GeoDataManager) Start() {
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-g.stopCh:
				return
			case <-ticker.C:
				g.maybeAutoUpdate()
			}
		}
	}()
}

func (g *GeoDataManager) Stop() {
	g.mu.Lock()
	if !g.stopped {
		g.stopped = true
		close(g.stopCh)
	}
	g.mu.Unlock()
}

func (g *GeoDataManager) maybeAutoUpdate() {
	if !g.canUpdate() || g.rules == nil {
		return
	}
	gd := g.rules.Get().GeoData
	if !gd.AutoUpdate {
		return
	}
	if g.quality != nil {
		pol := g.quality.PublicPolicy()
		if quality.InBlackoutWindow(time.Now(), pol.BlackoutWindows) {
			return
		}
	}
	interval := time.Duration(gd.IntervalDays) * 24 * time.Hour
	if interval < 24*time.Hour {
		interval = 7 * 24 * time.Hour
	}
	if gd.LastUpdated != "" {
		if t, err := time.Parse(time.RFC3339, gd.LastUpdated); err == nil {
			if time.Since(t) < interval {
				return
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	_, _ = g.UpdateNow(ctx)
}

func (g *GeoDataManager) Inspect(ctx context.Context) GeoDataStatus {
	g.mu.Lock()
	updating := g.updating
	g.mu.Unlock()

	st := GeoDataStatus{
		Files:     make([]GeoDataFileInfo, 0, len(geoDataNames)),
		Config:    DefaultGeoDataConfig(),
		CanUpdate: g.canUpdate(),
		Updating:  updating,
	}
	if g.rules != nil {
		st.Config = g.rules.Get().GeoData
	}

	if !g.canUpdate() {
		st.Detail = "未配置目标设备，无法读取 GeoData 规则库状态"
		for _, nm := range geoDataNames {
			st.Files = append(st.Files, GeoDataFileInfo{Name: nm, Path: "/usr/share/dae/" + nm})
		}
		return st
	}

	if g.cfg.DeployMode == "local" {
		for _, nm := range geoDataNames {
			st.Files = append(st.Files, inspectLocalGeoFile(nm))
		}
		return st
	}

	// ssh_manager mode: portable BusyBox + GNU coreutils inspection command
	script := `for f in geoip.dat geosite.dat; do
  p="/usr/share/dae/$f"
  [ -e "$p" ] || p="/usr/share/v2ray/$f"
  [ -e "$p" ] || p="/etc/dae/$f"
  if [ -e "$p" ]; then
    rp=$(readlink -f "$p" 2>/dev/null || echo "$p")
    sz=$(wc -c < "$rp" 2>/dev/null | tr -d ' ')
    mt=$(date -u -r "$rp" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "")
    sh=$(sha256sum "$rp" 2>/dev/null | awk '{print substr($1,1,12)}')
    echo "FOUND|$f|$p|$rp|$sz|$mt|$sh"
  else
    echo "MISS|$f|/usr/share/dae/$f"
  fi
done`
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	args := append(append([]string{}, g.cfg.SSHCommand[1:]...), script)
	out, err := exec.CommandContext(cctx, g.cfg.SSHCommand[0], args...).Output()
	if err != nil {
		st.Detail = "读取路由器 GeoData 失败: " + config.RedactString(err.Error(), true, 120)
		for _, nm := range geoDataNames {
			st.Files = append(st.Files, GeoDataFileInfo{Name: nm, Path: "/usr/share/dae/" + nm})
		}
		return st
	}
	found := map[string]GeoDataFileInfo{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) >= 7 && parts[0] == "FOUND" {
			sz, _ := strconv.ParseInt(parts[4], 10, 64)
			found[parts[1]] = GeoDataFileInfo{
				Name:      parts[1],
				Path:      parts[2],
				RealPath:  parts[3],
				Exists:    true,
				SizeBytes: sz,
				ModTime:   parts[5],
				SHA12:     parts[6],
			}
		} else if len(parts) >= 3 && parts[0] == "MISS" {
			found[parts[1]] = GeoDataFileInfo{Name: parts[1], Path: parts[2], Exists: false}
		}
	}
	for _, nm := range geoDataNames {
		if info, ok := found[nm]; ok {
			st.Files = append(st.Files, info)
		} else {
			st.Files = append(st.Files, GeoDataFileInfo{Name: nm, Path: "/usr/share/dae/" + nm})
		}
	}
	return st
}

func inspectLocalGeoFile(name string) GeoDataFileInfo {
	candidates := []string{
		filepath.Join("/usr/share/dae", name),
		filepath.Join("/usr/share/v2ray", name),
		filepath.Join("/etc/dae", name),
	}
	for _, p := range candidates {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		rp := p
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			rp = resolved
		}
		sha := ""
		if sum, err := VerifyFileSHA256(rp, ""); err == nil {
			sha = short12(sum)
		}
		return GeoDataFileInfo{
			Name:      name,
			Path:      p,
			RealPath:  rp,
			Exists:    true,
			SizeBytes: fi.Size(),
			ModTime:   fi.ModTime().UTC().Format(time.RFC3339),
			SHA12:     sha,
		}
	}
	return GeoDataFileInfo{Name: name, Path: filepath.Join("/usr/share/dae", name)}
}

func downloadWithMirrors(ctx context.Context, baseURL string, mirror string, destPath string) error {
	prefixes := resolveGeoMirrorCandidates(mirror)
	client := &http.Client{Timeout: 120 * time.Second}
	var lastErr error
	for _, prefix := range prefixes {
		url := prefix + baseURL
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "DaePulse-GeoData/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, prefix)
			continue
		}
		f, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			_ = resp.Body.Close()
			return err
		}
		_, copyErr := io.Copy(f, io.LimitReader(resp.Body, 128<<20))
		_ = resp.Body.Close()
		_ = f.Close()
		if copyErr != nil {
			lastErr = copyErr
			continue
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("下载失败")
	}
	return lastErr
}

func (g *GeoDataManager) UpdateNow(ctx context.Context) (GeoDataStatus, error) {
	if !g.canUpdate() {
		return g.Inspect(ctx), fmt.Errorf("未配置目标设备（deploy_mode: readonly），无法更新 GeoData")
	}
	g.mu.Lock()
	if g.updating {
		g.mu.Unlock()
		return g.Inspect(ctx), fmt.Errorf("规则库更新任务正在进行中")
	}
	g.updating = true
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.updating = false
		g.mu.Unlock()
	}()

	cfg := DefaultGeoDataConfig()
	if g.rules != nil {
		cfg = g.rules.Get().GeoData
	}

	tmpDir, err := os.MkdirTemp("", "daepulse-geodata-*")
	if err != nil {
		return g.Inspect(ctx), err
	}
	defer os.RemoveAll(tmpDir)

	files := []struct {
		name string
		url  string
	}{
		{"geoip.dat", geoIPBaseURL},
		{"geosite.dat", geoSiteBaseURL},
	}

	localPaths := map[string]string{}
	for _, item := range files {
		sumPath := filepath.Join(tmpDir, item.name+".sha256sum")
		datPath := filepath.Join(tmpDir, item.name)
		if err := downloadWithMirrors(ctx, item.url+".sha256sum", cfg.Mirror, sumPath); err != nil {
			msg := fmt.Sprintf("下载 %s 校验文件失败: %v", item.name, err)
			if g.rules != nil {
				_ = g.rules.UpdateGeoStatus("", msg)
			}
			return g.Inspect(ctx), fmt.Errorf("%s", msg)
		}
		sumBytes, err := os.ReadFile(sumPath)
		if err != nil {
			return g.Inspect(ctx), err
		}
		expectedHex, err := ParseSHA256SumFile(string(sumBytes))
		if err != nil {
			if g.rules != nil {
				_ = g.rules.UpdateGeoStatus("", err.Error())
			}
			return g.Inspect(ctx), err
		}
		if err := downloadWithMirrors(ctx, item.url, cfg.Mirror, datPath); err != nil {
			msg := fmt.Sprintf("下载 %s 失败: %v", item.name, err)
			if g.rules != nil {
				_ = g.rules.UpdateGeoStatus("", msg)
			}
			return g.Inspect(ctx), fmt.Errorf("%s", msg)
		}
		if _, err := VerifyFileSHA256(datPath, expectedHex); err != nil {
			msg := fmt.Sprintf("%s %v", item.name, err)
			if g.rules != nil {
				_ = g.rules.UpdateGeoStatus("", msg)
			}
			return g.Inspect(ctx), fmt.Errorf("%s", msg)
		}
		localPaths[item.name] = datPath
	}

	curStatus := g.Inspect(ctx)
	targets := map[string]string{}
	for _, fi := range curStatus.Files {
		if fi.RealPath != "" {
			targets[fi.Name] = fi.RealPath
		} else {
			targets[fi.Name] = fi.Path
		}
	}

	var installErr error
	if g.cfg.DeployMode == "local" {
		installErr = g.installLocalGeoData(ctx, localPaths, targets)
	} else {
		installErr = g.installSSHGeoData(ctx, localPaths, targets)
	}
	if installErr != nil {
		if g.rules != nil {
			_ = g.rules.UpdateGeoStatus("", installErr.Error())
		}
		return g.Inspect(ctx), installErr
	}

	nowStr := time.Now().Format(time.RFC3339)
	if g.rules != nil {
		_ = g.rules.UpdateGeoStatus(nowStr, "")
	}
	return g.Inspect(ctx), nil
}

func (g *GeoDataManager) installLocalGeoData(ctx context.Context, localPaths, targets map[string]string) error {
	backups := map[string]string{}
	restore := func() {
		for dst, bak := range backups {
			_ = os.Rename(bak, dst)
		}
	}
	for _, nm := range geoDataNames {
		src := localPaths[nm]
		dst := targets[nm]
		if dst == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			restore()
			return err
		}
		raw, err := os.ReadFile(src)
		if err != nil {
			restore()
			return err
		}
		if _, err := os.Stat(dst); err == nil {
			bak := dst + ".daepulse.bak"
			oldRaw, err := os.ReadFile(dst)
			if err != nil {
				restore()
				return err
			}
			if err := os.WriteFile(bak, oldRaw, 0o644); err != nil {
				restore()
				return err
			}
			backups[dst] = bak
		}
		tmp := dst + ".daepulse.tmp"
		if err := os.WriteFile(tmp, raw, 0o644); err != nil {
			restore()
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			restore()
			return err
		}
	}

	daeBin := findDAEBinary()
	if out, err := exec.CommandContext(ctx, daeBin, "validate", "-c", g.cfg.ConfigPath).CombinedOutput(); err != nil {
		restore()
		return fmt.Errorf("新规则库 dae validate 校验失败，已自动回滚: %s", config.RedactString(strings.TrimSpace(string(out)), true, 140))
	}
	if g.dep != nil {
		if err := g.dep.reloadDAE(ctx, daeBin); err != nil {
			restore()
			_ = g.dep.reloadDAE(ctx, daeBin)
			return fmt.Errorf("规则库重载失败，已自动回滚: %v", err)
		}
	}
	for _, bak := range backups {
		_ = os.Remove(bak)
	}
	return nil
}

func (g *GeoDataManager) installSSHGeoData(ctx context.Context, localPaths, targets map[string]string) error {
	// Upload both files to /tmp/*.daepulse.tmp
	for _, nm := range geoDataNames {
		dst := targets[nm]
		data, err := os.ReadFile(localPaths[nm])
		if err != nil {
			return err
		}
		tmpPath := dst + ".daepulse.tmp"
		cmdStr := fmt.Sprintf("mkdir -p %s && cat > %s && chmod 644 %s", shellQuote(filepath.Dir(dst)), shellQuote(tmpPath), shellQuote(tmpPath))
		args := append(append([]string{}, g.cfg.SSHCommand[1:]...), cmdStr)
		cmd := exec.CommandContext(ctx, g.cfg.SSHCommand[0], args...)
		cmd.Stdin = bytes.NewReader(data)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("上传 %s 失败: %s", nm, config.RedactString(string(out), true, 140))
		}
	}

	// Backup, atomic replace, validate, hot_reload, restore on failure
	ipDst := shellQuote(targets["geoip.dat"])
	siteDst := shellQuote(targets["geosite.dat"])
	cfgPath := shellQuote(g.cfg.ConfigPath)
	applyScript := fmt.Sprintf(`set -e
rollback() {
  [ -f %s.daepulse.bak ] && mv -f %s.daepulse.bak %s || true
  [ -f %s.daepulse.bak ] && mv -f %s.daepulse.bak %s || true
  rm -f %s.daepulse.tmp %s.daepulse.tmp
}
[ -f %s ] && cp -p %s %s.daepulse.bak || true
[ -f %s ] && cp -p %s %s.daepulse.bak || true
mv -f %s.daepulse.tmp %s
mv -f %s.daepulse.tmp %s
if ! dae validate -c %s >/dev/null 2>&1; then
  rollback
  echo "VALIDATE_FAILED"
  exit 1
fi
if [ -x /etc/init.d/dae ]; then
  if ! /etc/init.d/dae hot_reload >/dev/null 2>&1; then
    rollback
    /etc/init.d/dae hot_reload >/dev/null 2>&1 || true
    echo "RELOAD_FAILED"
    exit 1
  fi
fi
rm -f %s.daepulse.bak %s.daepulse.bak
echo "OK"
`,
		ipDst, ipDst, ipDst,
		siteDst, siteDst, siteDst,
		ipDst, siteDst,
		ipDst, ipDst, ipDst,
		siteDst, siteDst, siteDst,
		ipDst, ipDst,
		siteDst, siteDst,
		cfgPath,
		ipDst, siteDst,
	)
	args := append(append([]string{}, g.cfg.SSHCommand[1:]...), applyScript)
	out, err := exec.CommandContext(ctx, g.cfg.SSHCommand[0], args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("应用 GeoData 失败（已回滚）: %s", config.RedactString(strings.TrimSpace(string(out)), true, 160))
	}
	if g.dep != nil {
		if _, ok := g.dep.VerifyConnectivity(ctx); !ok {
			return fmt.Errorf("新规则库已热重载，但部分连通性自检未通过，请查看诊断")
		}
	}
	return nil
}
