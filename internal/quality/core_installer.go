package quality

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	minDiskFreeMB   = 150
	minMemAvailMB   = 128
	maxArchiveBytes = 100 * 1024 * 1024
)

func DefaultMirrors() []MirrorPreset {
	return []MirrorPreset{
		{ID: "auto", Label: "自动优选加速源（推荐）", Prefix: "auto"},
		{ID: "gh-proxy", Label: "gh-proxy.com 加速", Prefix: "https://gh-proxy.com/"},
		{ID: "ghfast", Label: "ghfast.top 加速", Prefix: "https://ghfast.top/"},
		{ID: "direct", Label: "GitHub 官方直连", Prefix: ""},
	}
}

func isMuslSystem() bool {
	musl, _ := filepath.Glob("/lib/ld-musl-*.so*")
	if len(musl) == 0 {
		return false
	}
	gnu1, _ := filepath.Glob("/lib/ld-linux*.so*")
	gnu2, _ := filepath.Glob("/lib64/ld-linux*.so*")
	return len(gnu1) == 0 && len(gnu2) == 0
}

func coreCatalogFor(musl bool) []CoreCatalogEntry {
	sbAMD64URL := "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-amd64.tar.gz"
	sbAMD64SHA := "4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec"
	sbARM64URL := "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-arm64.tar.gz"
	sbARM64SHA := "ec4d676f4f92b6f75065eb9b8e5ea9a3f4181d0624ba1517b5bebd4409bf4182"
	sbAMD64Note := "推荐，兼容 Xray v26 REALITY 与 AnyTLS"
	sbARM64Note := "适用于 ARM64 Linux / 软路由"
	if musl {
		sbAMD64URL = "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-amd64-musl.tar.gz"
		sbAMD64SHA = "95f82cd869cb8589c8f76964bfb9d6ec9eb60cfc16bcaf6ba9c16cba5378036e"
		sbARM64URL = "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-arm64-musl.tar.gz"
		sbARM64SHA = "e3baa266d0cdc3e893802c49464455fc043cf0e2712946ea438d01aad2a0624a"
		sbAMD64Note = "推荐（musl 版本，适配 OpenWrt / Alpine），兼容 Xray v26 REALITY 与 AnyTLS"
		sbARM64Note = "推荐（musl 版本，适配 OpenWrt / GL-MT6000 等 ARM64 路由器）"
	}
	return []CoreCatalogEntry{
		{
			Type:          "sing-box",
			Version:       "v1.14.11",
			Arch:          "amd64",
			URL:           sbAMD64URL,
			ArchiveSHA256: sbAMD64SHA,
			Status:        "supported",
			Note:          sbAMD64Note,
		},
		{
			Type:          "sing-box",
			Version:       "v1.14.11",
			Arch:          "arm64",
			URL:           sbARM64URL,
			ArchiveSHA256: sbARM64SHA,
			Status:        "supported",
			Note:          sbARM64Note,
		},
		{
			Type:          "mihomo",
			Version:       "v1.19.36",
			Arch:          "amd64",
			URL:           "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-amd64-v2-v1.19.36.gz",
			ArchiveSHA256: "1fd82d96b16861a096bb4c67b5d5eb9c5ed3f6aee7d778ad42da8530a634dc20",
			Status:        "supported",
			Note:          "兼容 ClashMeta 导出；注意对 Xray v26 REALITY 可能不兼容",
		},
		{
			Type:          "mihomo",
			Version:       "v1.19.36",
			Arch:          "arm64",
			URL:           "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-arm64-v1.19.36.gz",
			ArchiveSHA256: "8ded8c0519e8c10cecdc0e41f1317e798c47947f7337c91a562600ab3ce60925",
			Status:        "supported",
			Note:          "适用于 ARM64 Linux / 软路由",
		},
	}
}

func CoreCatalog() []CoreCatalogEntry {
	return coreCatalogFor(isMuslSystem())
}

func isSupportedCoreType(coreType string) bool {
	return coreType == "mihomo" || coreType == "sing-box"
}

func CheckResources(dataDir string) HostResources {
	disk := platformDiskFreeMB(dataDir)
	mem := platformMemAvailMB()
	diskOK := disk < 0 || disk >= minDiskFreeMB
	memOK := mem < 0 || mem >= minMemAvailMB
	rec := diskOK && memOK
	msg := "设备资源充足，可流畅运行 300+ 节点评测"
	if !diskOK && !memOK {
		msg = fmt.Sprintf("磁盘（剩余 %d MB）与内存（可用 %d MB）偏紧，建议将评测并发批次调低至 5–10", disk, mem)
	} else if !diskOK {
		msg = fmt.Sprintf("剩余磁盘仅 %d MB（建议 ≥ %d MB），暂不建议下载评测内核", disk, minDiskFreeMB)
	} else if !memOK {
		msg = fmt.Sprintf("可用内存仅 %d MB（建议 ≥ %d MB），建议将评测并发批次调低至 5–10", mem, minMemAvailMB)
	}
	return HostResources{
		FreeDiskMB:  disk,
		AvailMemMB:  mem,
		DiskOK:      diskOK,
		MemOK:       memOK,
		Arch:        runtime.GOARCH,
		OS:          runtime.GOOS,
		Recommended: rec,
		Message:     msg,
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func probeCoreVersion(coreType, path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	args := []string{"-v"}
	if coreType == "sing-box" {
		args = []string{"version"}
	}
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("内核自检失败: %w", err)
	}
	line := strings.TrimSpace(string(out))
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if len(line) > 120 {
		line = line[:120]
	}
	return line, nil
}

func isRegularExec(path string) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	return st.Mode().Perm()&0o111 != 0
}

func catalogMatch(coreType, sha string) bool {
	for _, e := range CoreCatalog() {
		if e.Type == coreType && e.Arch == runtime.GOARCH && e.BinarySHA256 != "" && strings.EqualFold(e.BinarySHA256, sha) {
			return true
		}
	}
	return false
}

func findCatalogEntry(coreType string) (CoreCatalogEntry, bool) {
	for _, e := range CoreCatalog() {
		if e.Type == coreType && e.Arch == runtime.GOARCH && e.Status == "supported" {
			return e, true
		}
	}
	return CoreCatalogEntry{}, false
}

func DetectLocalCores(dataDir string) []DetectedCore {
	type cand struct {
		coreType string
		path     string
	}
	var candidates []cand
	candidates = append(candidates,
		cand{"sing-box", filepath.Join(dataDir, "bin", "sing-box")},
		cand{"mihomo", filepath.Join(dataDir, "bin", "mihomo")},
	)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if matches, _ := filepath.Glob(filepath.Join(home, "workspace", "infra", "network", "proxy-quality", "bin", "sing-box*")); len(matches) > 0 {
			for _, m := range matches {
				candidates = append(candidates, cand{"sing-box", m})
			}
		}
		if matches, _ := filepath.Glob(filepath.Join(home, "workspace", "infra", "network", "proxy-quality", "bin", "mihomo*")); len(matches) > 0 {
			for _, m := range matches {
				candidates = append(candidates, cand{"mihomo", m})
			}
		}
	}
	candidates = append(candidates,
		cand{"sing-box", "/usr/local/bin/sing-box"},
		cand{"sing-box", "/usr/bin/sing-box"},
		cand{"mihomo", "/usr/local/bin/mihomo"},
		cand{"mihomo", "/usr/bin/mihomo"},
	)

	seen := map[string]bool{}
	var out []DetectedCore
	for _, c := range candidates {
		if c.path == "" || seen[c.path] {
			continue
		}
		seen[c.path] = true
		if !isRegularExec(c.path) {
			continue
		}
		ver, err := probeCoreVersion(c.coreType, c.path)
		if err != nil {
			continue
		}
		sha, err := fileSHA256(c.path)
		if err != nil {
			continue
		}
		out = append(out, DetectedCore{
			Type:           c.coreType,
			Path:           c.path,
			Version:        ver,
			SHA256:         sha,
			MatchesCatalog: catalogMatch(c.coreType, sha),
		})
	}
	return out
}

// CoreInstaller tracks background or synchronous kernel installation state.
type CoreInstaller struct {
	mu          sync.RWMutex
	dataDir     string
	store       *Store
	installing  bool
	stage       string
	percent     int
	lastErr     string
	httpTimeout time.Duration
}

func NewCoreInstaller(dataDir string, store *Store) *CoreInstaller {
	return &CoreInstaller{
		dataDir:     dataDir,
		store:       store,
		httpTimeout: 180 * time.Second,
	}
}

func (ci *CoreInstaller) setProgress(stage string, pct int, errMsg string, active bool) {
	ci.mu.Lock()
	ci.installing = active
	ci.stage = stage
	ci.percent = pct
	ci.lastErr = errMsg
	ci.mu.Unlock()
}

func (ci *CoreInstaller) Status() CoreStatus {
	pol := ci.store.Policy()
	ci.mu.RLock()
	installing, stage, pct, lastErr := ci.installing, ci.stage, ci.percent, ci.lastErr
	ci.mu.RUnlock()

	st := CoreStatus{
		CoreType:       pol.CoreType,
		CorePath:       pol.CorePath,
		CoreSHA256:     pol.CoreSHA256,
		Installing:     installing,
		InstallStage:   stage,
		InstallPercent: pct,
		InstallError:   lastErr,
		Resources:      CheckResources(ci.dataDir),
		DetectedLocal:  DetectLocalCores(ci.dataDir),
		Catalog:        CoreCatalog(),
		Mirrors:        DefaultMirrors(),
	}
	if pol.CorePath != "" && isRegularExec(pol.CorePath) {
		if ver, err := probeCoreVersion(pol.CoreType, pol.CorePath); err == nil {
			st.Installed = true
			st.CoreVersion = ver
			if st.CoreSHA256 == "" {
				if sha, err := fileSHA256(pol.CorePath); err == nil {
					st.CoreSHA256 = sha
				}
			}
		}
	}
	return st
}

// SwitchCore switches the active probe core to an already-installed/detected local binary.
func (ci *CoreInstaller) SwitchCore(coreType, corePath string) error {
	ct := strings.TrimSpace(coreType)
	if !isSupportedCoreType(ct) {
		return fmt.Errorf("不支持的内核类型: %s", ct)
	}
	p := strings.TrimSpace(corePath)
	if p == "" {
		for _, dc := range DetectLocalCores(ci.dataDir) {
			if dc.Type == ct {
				p = dc.Path
				break
			}
		}
	}
	if p == "" {
		return fmt.Errorf("未检测到已安装的 %s 内核，请先下载或指定本地路径", ct)
	}
	if !isRegularExec(p) {
		return fmt.Errorf("指定内核不可执行: %s", p)
	}
	if _, err := probeCoreVersion(ct, p); err != nil {
		return err
	}
	sha, err := fileSHA256(p)
	if err != nil {
		return fmt.Errorf("计算 SHA-256 失败: %w", err)
	}
	_, err = ci.store.UpdatePolicy(func(pol *Policy) error {
		pol.CoreType = ct
		pol.CorePath = p
		pol.CoreSHA256 = sha
		pol.Enabled = true
		return nil
	})
	return err
}

// Install binds a verified local core or downloads & SHA-256 checks an official release.
func (ci *CoreInstaller) Install(ctx context.Context, req InstallCoreRequest) error {
	ci.mu.Lock()
	if ci.installing {
		ci.mu.Unlock()
		return fmt.Errorf("内核安装任务正在进行中")
	}
	ci.installing = true
	ci.stage = "准备中"
	ci.percent = 5
	ci.lastErr = ""
	ci.mu.Unlock()

	fail := func(err error) error {
		ci.setProgress("失败", 0, err.Error(), false)
		return err
	}

	coreType := strings.TrimSpace(req.CoreType)
	if coreType == "" {
		coreType = "sing-box"
	}
	if !isSupportedCoreType(coreType) {
		return fail(fmt.Errorf("当前暂不支持 %s 内核，请选择 sing-box 或 mihomo", coreType))
	}

	var corePath, coreSHA string
	switch strings.TrimSpace(req.Mode) {
	case "local":
		ci.setProgress("校验本机内核", 40, "", true)
		p := strings.TrimSpace(req.LocalPath)
		if p == "" {
			return fail(fmt.Errorf("请填写本机内核绝对路径"))
		}
		if !isRegularExec(p) {
			return fail(fmt.Errorf("指定文件不存在或不可执行: %s", p))
		}
		if _, err := probeCoreVersion(coreType, p); err != nil {
			return fail(err)
		}
		sha, err := fileSHA256(p)
		if err != nil {
			return fail(fmt.Errorf("计算 SHA-256 失败: %w", err))
		}
		corePath = p
		coreSHA = sha
	case "download", "":
		res := CheckResources(ci.dataDir)
		if !res.DiskOK {
			return fail(fmt.Errorf("%s", res.Message))
		}
		entry, ok := findCatalogEntry(coreType)
		if !ok {
			return fail(fmt.Errorf("未找到适用于 %s 的官方 %s 下载项", runtime.GOARCH, coreType))
		}
		path, sha, err := ci.downloadAndInstall(ctx, entry, req.Mirror, req.ProxyURL)
		if err != nil {
			return fail(err)
		}
		corePath = path
		coreSHA = sha
	default:
		return fail(fmt.Errorf("未知安装模式: %s", req.Mode))
	}

	ci.setProgress("保存配置", 95, "", true)
	if _, err := ci.store.UpdatePolicy(func(pol *Policy) error {
		pol.CoreType = coreType
		pol.CorePath = corePath
		pol.CoreSHA256 = coreSHA
		if req.Mirror != "" {
			pol.DownloadMirror = strings.TrimSpace(req.Mirror)
		}
		if req.ProxyURL != "" {
			pol.DownloadProxy = strings.TrimSpace(req.ProxyURL)
		}
		if strings.TrimSpace(req.SubStoreURL) != "" {
			pol.SubStoreURL = strings.TrimSpace(req.SubStoreURL)
		}
		if req.EnableQuality {
			pol.Enabled = true
		}
		return nil
	}); err != nil {
		return fail(fmt.Errorf("保存策略失败: %w", err))
	}
	ci.setProgress("已完成", 100, "", false)
	return nil
}

func resolveDownloadURLs(baseURL, mirror string) []string {
	m := strings.TrimSpace(mirror)
	if m == "auto" {
		return []string{
			"https://gh-proxy.com/" + baseURL,
			"https://ghfast.top/" + baseURL,
			baseURL,
		}
	}
	if m == "" {
		return []string{baseURL}
	}
	if !strings.HasSuffix(m, "/") {
		m += "/"
	}
	return []string{m + baseURL, baseURL}
}

func (ci *CoreInstaller) downloadAndInstall(ctx context.Context, entry CoreCatalogEntry, mirror, proxyURL string) (string, string, error) {
	binDir := filepath.Join(ci.dataDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return "", "", fmt.Errorf("创建内核目录失败: %w", err)
	}

	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if p := strings.TrimSpace(proxyURL); p != "" {
		pu, err := url.Parse(p)
		if err != nil {
			return "", "", fmt.Errorf("代理地址无效: %w", err)
		}
		transport.Proxy = http.ProxyURL(pu)
	}
	client := &http.Client{Transport: transport, Timeout: ci.httpTimeout}

	isTarGz := strings.HasSuffix(strings.ToLower(entry.URL), ".tar.gz")
	ext := ".gz"
	if isTarGz {
		ext = ".tar.gz"
	}
	urls := resolveDownloadURLs(entry.URL, mirror)
	tmpArchive := filepath.Join(binDir, "."+entry.Type+".download"+ext)
	defer os.Remove(tmpArchive)

	var lastErr error
	var downloaded bool
	for idx, dlURL := range urls {
		ci.setProgress(fmt.Sprintf("正在下载 %s (%d/%d)", entry.Type, idx+1, len(urls)), 10, "", true)
		if err := ci.fetchToFile(ctx, client, dlURL, tmpArchive); err != nil {
			lastErr = err
			continue
		}
		downloaded = true
		break
	}
	if !downloaded {
		return "", "", fmt.Errorf("所有下载源均失败: %v", lastErr)
	}

	ci.setProgress("正在校验 SHA-256", 75, "", true)
	archSHA, err := fileSHA256(tmpArchive)
	if err != nil {
		return "", "", fmt.Errorf("读取压缩包摘要失败: %w", err)
	}
	if entry.ArchiveSHA256 != "" && !strings.EqualFold(archSHA, entry.ArchiveSHA256) {
		return "", "", fmt.Errorf("下载包 SHA-256 校验失败（已拒绝安装）")
	}

	ci.setProgress("正在解压内核", 82, "", true)
	tmpBin := filepath.Join(binDir, "."+entry.Type+".tmp")
	defer os.Remove(tmpBin)
	if isTarGz {
		if err := extractTarGzBinary(tmpArchive, entry.Type, tmpBin); err != nil {
			return "", "", fmt.Errorf("解压 tar.gz 内核失败: %w", err)
		}
	} else {
		if err := gunzipFile(tmpArchive, tmpBin); err != nil {
			return "", "", fmt.Errorf("解压内核失败: %w", err)
		}
	}
	if err := os.Chmod(tmpBin, 0o700); err != nil {
		return "", "", err
	}

	binSHA, err := fileSHA256(tmpBin)
	if err != nil {
		return "", "", err
	}
	if entry.BinarySHA256 != "" && !strings.EqualFold(binSHA, entry.BinarySHA256) {
		return "", "", fmt.Errorf("解压后内核 SHA-256 校验失败（已拒绝安装）")
	}

	ci.setProgress("正在执行内核自检", 90, "", true)
	if _, err := probeCoreVersion(entry.Type, tmpBin); err != nil {
		return "", "", err
	}

	finalPath := filepath.Join(binDir, entry.Type)
	if err := os.Rename(tmpBin, finalPath); err != nil {
		return "", "", fmt.Errorf("写入内核失败: %w", err)
	}
	return finalPath, binSHA, nil
}

func (ci *CoreInstaller) fetchToFile(ctx context.Context, client *http.Client, targetURL, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "DaePulse-CoreInstaller/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	total := resp.ContentLength
	var written int64
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > maxArchiveBytes {
				return fmt.Errorf("下载文件超出大小限制")
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				return werr
			}
			if total > 0 {
				pct := 10 + int(60*written/total)
				if pct > 70 {
					pct = 70
				}
				ci.setProgress("正在下载内核", pct, "", true)
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

func gunzipFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	gz, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	defer gz.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, io.LimitReader(gz, 200*1024*1024))
	return err
}

func extractTarGzBinary(src, targetName, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	gz, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("压缩包中未找到 %s 二进制", targetName)
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) != targetName {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(tr, 200*1024*1024))
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
}
