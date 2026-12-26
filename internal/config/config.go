package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	secretRe = regexp.MustCompile(`(?i)(://[^\s/]+:[^\s/@]+@)|([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})|((password|passwd|secret|token|bearer|uuid|authsid|sid)\s*[:=]\s*['"]?[^\s,'";]+)`)
	urlRe    = regexp.MustCompile(`://`)
	ipv4Re   = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)
)

// RedactText strips sensitive credentials and optionally URLs/IPv4 addresses.
func RedactText(value any, hideURLsAndIPs bool, maxLen int) any {
	if value == nil {
		return nil
	}
	switch v := value.(type) {
	case bool, int, int64, float64:
		return v
	case string:
		if secretRe.MatchString(v) {
			return "[redacted]"
		}
		if hideURLsAndIPs && (urlRe.MatchString(v) || ipv4Re.MatchString(v)) {
			return "[redacted]"
		}
		if maxLen > 0 && len(v) > maxLen {
			return v[:maxLen]
		}
		return v
	default:
		s := fmt.Sprint(v)
		if maxLen > 0 && len(s) > maxLen {
			return s[:maxLen]
		}
		return s
	}
}

// RedactString returns a sanitized string.
func RedactString(s string, hideURLsAndIPs bool, maxLen int) string {
	out := RedactText(s, hideURLsAndIPs, maxLen)
	if out == nil {
		return ""
	}
	return fmt.Sprint(out)
}

// ToInt64 parses stringified integers returned by DAE Native API v1.
func ToInt64(v any, fallback int64) int64 {
	if v == nil {
		return fallback
	}
	switch x := v.(type) {
	case bool:
		return fallback
	case int:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return fallback
		}
		return n
	default:
		n, err := strconv.ParseInt(strings.TrimSpace(fmt.Sprint(v)), 10, 64)
		if err != nil {
			return fallback
		}
		return n
	}
}

// ToFloat64 parses numeric or stringified float values.
func ToFloat64(v any) (float64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case bool:
		return 0, false
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

type ServerConfig struct {
	Host        string   `yaml:"host"`
	Port        int      `yaml:"port"`
	CORSOrigins []string `yaml:"cors_origins"`
}

type DaeConfig struct {
	APIURL              string  `yaml:"api_url"`
	APISecret           string  `yaml:"api_secret"`
	HostHeader          string  `yaml:"host_header"`
	TimeoutSeconds      float64 `yaml:"timeout_seconds"`
	NodeCacheTTLSeconds int     `yaml:"node_cache_ttl_seconds"`
}

type AuthConfig struct {
	AdminToken string `yaml:"admin_token"`
}

type DevicesConfig struct {
	Aliases             map[string]string `yaml:"aliases"`
	DHCPCmd             []string          `yaml:"dhcp_cmd"`
	DHCPCacheTTLSeconds int               `yaml:"dhcp_cache_ttl_seconds"`
}

type TelemetryConfig struct {
	Enabled    bool     `yaml:"enabled"`
	ReportsDir string   `yaml:"reports_dir"`
	Phase2Root string   `yaml:"phase2_root"`
	RefreshCmd []string `yaml:"refresh_cmd"`
}

type InfraConfig struct {
	Enabled         bool     `yaml:"enabled"`
	SummaryCmd      []string `yaml:"summary_cmd"`
	CacheTTLSeconds int      `yaml:"cache_ttl_seconds"`
}

type QualityConfig struct {
	Enabled        bool   `yaml:"enabled"`
	SubStoreURL    string `yaml:"substore_url"`
	CoreType       string `yaml:"core_type"`
	CorePath       string `yaml:"core_path"`
	CoreSHA256     string `yaml:"core_sha256"`
	DownloadMirror string `yaml:"download_mirror"`
	DownloadProxy  string `yaml:"download_proxy"`
	BypassDSCP     int    `yaml:"bypass_dscp"`
	BatchSize      int    `yaml:"batch_size"`
}

type StudioConfig struct {
	// Deprecated: write permission is now controlled by quality policy publish_mode when deploy_mode has a valid target.
	DeployEnabled bool     `yaml:"deploy_enabled"`
	DeployMode    string   `yaml:"deploy_mode"` // "readonly" | "local" | "ssh_manager"
	ConfigPath    string   `yaml:"config_path"`
	SSHCommand    []string `yaml:"ssh_cmd"`
	ManagerScript string   `yaml:"manager_script"`
}

type StorageConfig struct {
	DataDir    string `yaml:"data_dir"`
	SQLitePath string `yaml:"sqlite_path"`
}

type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Dae       DaeConfig       `yaml:"dae"`
	Auth      AuthConfig      `yaml:"auth"`
	Devices   DevicesConfig   `yaml:"devices"`
	Telemetry TelemetryConfig `yaml:"telemetry"`
	Infra     InfraConfig     `yaml:"infra"`
	Quality   QualityConfig   `yaml:"quality"`
	Studio    StudioConfig    `yaml:"studio"`
	Storage   StorageConfig   `yaml:"storage"`
	BaseDir   string          `yaml:"-"`
}

func Default() *Config {
	cwd, _ := os.Getwd()
	return &Config{
		Server: ServerConfig{Host: "0.0.0.0", Port: 8765},
		Dae: DaeConfig{
			APIURL:              "http://127.0.0.1:9527/api/v1",
			TimeoutSeconds:      6.0,
			NodeCacheTTLSeconds: 60,
		},
		Devices: DevicesConfig{
			Aliases:             map[string]string{},
			DHCPCacheTTLSeconds: 60,
		},
		Infra:   InfraConfig{CacheTTLSeconds: 60},
		Quality: QualityConfig{
			Enabled:    false,
			CoreType:   "mihomo",
			BypassDSCP: 4,
			BatchSize:  20,
		},
		Studio: StudioConfig{
			DeployEnabled: false,
			DeployMode:    "readonly",
			ConfigPath:    "/etc/dae/config.dae",
			ManagerScript: "/root/dae-manager.sh",
		},
		Storage: StorageConfig{DataDir: "data"},
		BaseDir: cwd,
	}
}

func (c *Config) ListenAddr() string {
	host := c.Server.Host
	if host == "" {
		host = "0.0.0.0"
	}
	port := c.Server.Port
	if port <= 0 {
		port = 8765
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func (c *Config) ResolvedDataDir() string {
	dir := strings.TrimSpace(c.Storage.DataDir)
	if dir == "" && strings.TrimSpace(c.Storage.SQLitePath) != "" {
		dir = filepath.Dir(c.Storage.SQLitePath)
	}
	if dir == "" {
		dir = "data"
	}
	if filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(c.BaseDir, dir)
}

func Load(path string, addrOverride, dataDirOverride string) (*Config, error) {
	cfg := Default()
	if path == "" {
		path = os.Getenv("DAEPULSE_CONFIG")
	}
	if path == "" {
		path = "config.yaml"
	}
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
		if abs, err := filepath.Abs(path); err == nil {
			cfg.BaseDir = filepath.Dir(abs)
		}
	}

	if v := os.Getenv("DAEPULSE_DAE_API_URL"); v != "" {
		cfg.Dae.APIURL = v
	}
	if v := os.Getenv("DAEPULSE_DAE_API_SECRET"); v != "" {
		cfg.Dae.APISecret = v
	}
	if v := os.Getenv("DAEPULSE_DAE_HOST_HEADER"); v != "" {
		cfg.Dae.HostHeader = v
	}
	if v, ok := os.LookupEnv("DAEPULSE_ADMIN_TOKEN"); ok {
		cfg.Auth.AdminToken = v
	}
	if v := os.Getenv("DAEPULSE_DATA_DIR"); v != "" {
		cfg.Storage.DataDir = v
	}
	if dataDirOverride != "" {
		cfg.Storage.DataDir = dataDirOverride
	}

	addr := addrOverride
	if addr == "" {
		addr = os.Getenv("DAEPULSE_ADDR")
	}
	if addr != "" {
		if idx := strings.LastIndex(addr, ":"); idx >= 0 {
			cfg.Server.Host = addr[:idx]
			if p, err := strconv.Atoi(addr[idx+1:]); err == nil && p > 0 {
				cfg.Server.Port = p
			}
		}
	}

	cfg.Dae.APIURL = strings.TrimRight(strings.TrimSpace(cfg.Dae.APIURL), "/")
	if cfg.Dae.APIURL == "" {
		cfg.Dae.APIURL = "http://127.0.0.1:9527/api/v1"
	}
	if cfg.Dae.TimeoutSeconds <= 0 {
		cfg.Dae.TimeoutSeconds = 6.0
	}
	if cfg.Dae.NodeCacheTTLSeconds < 10 {
		cfg.Dae.NodeCacheTTLSeconds = 60
	}
	if cfg.Devices.Aliases == nil {
		cfg.Devices.Aliases = map[string]string{}
	}
	if cfg.Devices.DHCPCacheTTLSeconds < 10 {
		cfg.Devices.DHCPCacheTTLSeconds = 60
	}
	if cfg.Infra.CacheTTLSeconds < 15 {
		cfg.Infra.CacheTTLSeconds = 60
	}
	if cfg.Quality.CoreType == "" {
		cfg.Quality.CoreType = "mihomo"
	}
	if cfg.Quality.BypassDSCP < 0 || cfg.Quality.BypassDSCP > 63 {
		cfg.Quality.BypassDSCP = 4
	}
	if cfg.Quality.BatchSize < 1 || cfg.Quality.BatchSize > 100 {
		cfg.Quality.BatchSize = 20
	}
	if cfg.Studio.DeployMode == "" {
		cfg.Studio.DeployMode = "readonly"
	}
	if cfg.Studio.ConfigPath == "" {
		cfg.Studio.ConfigPath = "/etc/dae/config.dae"
	}
	if cfg.Studio.ManagerScript == "" {
		cfg.Studio.ManagerScript = "/root/dae-manager.sh"
	}
	return cfg, nil
}
