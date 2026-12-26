package subscriptions

const (
	ConfigModeAuto            = "auto"
	ConfigModeFreshManaged    = "fresh_managed"
	ConfigModeExistingLayered = "existing_layered"

	SourceTypeURL    = "subscription_url"
	SourceTypeManual = "manual_nodes"
)

// Source is persisted locally in 0600 sources.json and holds sensitive URL/URI data.
type Source struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Type            string         `json:"type"`
	URL             string         `json:"url,omitempty"`
	RawURIs         string         `json:"raw_uris,omitempty"`
	Enabled         bool           `json:"enabled"`
	Pinned          bool           `json:"pinned"`
	AutoUpdateHours int            `json:"auto_update_hours"`
	FormatDetected  string         `json:"format_detected,omitempty"`
	NodeCount       int            `json:"node_count"`
	RegionCounts    map[string]int `json:"region_counts,omitempty"`
	ProtoCounts     map[string]int `json:"proto_counts,omitempty"`
	Usage           *Usage         `json:"usage,omitempty"`
	LastFetchedAt   string         `json:"last_fetched_at,omitempty"`
	LastError       string         `json:"last_error,omitempty"`
	CreatedAt       string         `json:"created_at"`
	UpdatedAt       string         `json:"updated_at"`
}

// ParsedNode is persisted locally in 0600 nodes_cache.json; never returned directly to clients.
type ParsedNode struct {
	Name        string         `json:"name"`
	Provider    string         `json:"provider,omitempty"`
	Proto       string         `json:"proto"`
	Region      string         `json:"region"`
	Server      string         `json:"server"`
	Port        int            `json:"port"`
	SourceID    string         `json:"source_id,omitempty"`
	Pinned      bool           `json:"pinned,omitempty"`
	OriginalURI string         `json:"original_uri,omitempty"`
	ClashMap    map[string]any `json:"clash_map,omitempty"`
}

// PublicNode is safe for API responses and browser rendering (no server, port, URI, or secrets).
type PublicNode struct {
	Name   string `json:"name"`
	Proto  string `json:"proto"`
	Region string `json:"region"`
	Pinned bool   `json:"pinned,omitempty"`
}

// PublicSource is safe for API responses and browser rendering (no raw URL or URIs).
type PublicSource struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Type            string         `json:"type"`
	HasSecret       bool           `json:"has_secret"`
	Enabled         bool           `json:"enabled"`
	Pinned          bool           `json:"pinned"`
	AutoUpdateHours int            `json:"auto_update_hours"`
	FormatDetected  string         `json:"format_detected,omitempty"`
	NodeCount       int            `json:"node_count"`
	RegionCounts    map[string]int `json:"region_counts,omitempty"`
	ProtoCounts     map[string]int `json:"proto_counts,omitempty"`
	Usage           *Usage         `json:"usage,omitempty"`
	LastFetchedAt   string         `json:"last_fetched_at,omitempty"`
	LastError       string         `json:"last_error,omitempty"`
	CreatedAt       string         `json:"created_at"`
	UpdatedAt       string         `json:"updated_at"`
	NodesPreview    []PublicNode   `json:"nodes_preview,omitempty"`
}

type Summary struct {
	ConfigMode     string         `json:"config_mode"`
	TotalSources   int            `json:"total_sources"`
	EnabledSources int            `json:"enabled_sources"`
	TotalNodes     int            `json:"total_nodes"`
	PinnedNodes    int            `json:"pinned_nodes"`
	RegionCounts   map[string]int `json:"region_counts"`
	ProtoCounts    map[string]int `json:"proto_counts"`
	Sources        []PublicSource `json:"sources"`
}

type PreviewRequest struct {
	Type    string `json:"type"`
	URL     string `json:"url"`
	RawURIs string `json:"raw_uris"`
}

type PreviewResponse struct {
	FormatDetected string         `json:"format_detected"`
	NodeCount      int            `json:"node_count"`
	RegionCounts   map[string]int `json:"region_counts"`
	ProtoCounts    map[string]int `json:"proto_counts"`
	NodesPreview   []PublicNode   `json:"nodes_preview"`
}

type CreateRequest struct {
	Name            string `json:"name"`
	Type            string `json:"type"`
	URL             string `json:"url"`
	RawURIs         string `json:"raw_uris"`
	Enabled         *bool  `json:"enabled"`
	Pinned          bool   `json:"pinned"`
	AutoUpdateHours *int   `json:"auto_update_hours"`
}

type UpdateRequest struct {
	Name            *string `json:"name"`
	URL             *string `json:"url"`
	RawURIs         *string `json:"raw_uris"`
	Enabled         *bool   `json:"enabled"`
	Pinned          *bool   `json:"pinned"`
	AutoUpdateHours *int    `json:"auto_update_hours"`
}

type ConnectivityResult struct {
	DirectOK  bool   `json:"direct_ok"`
	DirectMS  int64  `json:"direct_ms"`
	ProxyOK   bool   `json:"proxy_ok"`
	ProxyMS   int64  `json:"proxy_ms"`
	AIOK      bool   `json:"ai_ok"`
	AIMS      int64  `json:"ai_ms"`
	CheckedAt string `json:"checked_at"`
	Summary   string `json:"summary"`
}
