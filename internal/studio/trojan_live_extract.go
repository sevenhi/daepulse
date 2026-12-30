package studio

import (
	"errors"
	"strings"
	"unicode"

	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

// Fixed fail-closed reasons. They never include raw URIs, credentials, hosts,
// aliases, or parameter values.
var (
	errTrojanLiveSyntax       = errors.New("LIVE_SYNTAX")
	errTrojanLiveBlockCount   = errors.New("LIVE_NODE_BLOCK_COUNT")
	errTrojanLiveExternalRef  = errors.New("LIVE_EXTERNAL_REF")
	errTrojanLiveLine         = errors.New("LIVE_NODE_LINE")
	errTrojanLiveURI          = errors.New("LIVE_URI_INVALID")
	errTrojanLiveAdapt        = errors.New("LIVE_TROJAN_ADAPT")
	errTrojanLiveConflict     = errors.New("LIVE_CERT_CONFLICT")
	errTrojanSourceIncomplete = errors.New("SOURCE_INCOMPLETE")
	errTrojanSourceAdapt      = errors.New("SOURCE_TROJAN_ADAPT")
	errTrojanSourceConflict   = errors.New("SOURCE_CERT_CONFLICT")
	errTrojanSourceAlias      = errors.New("SOURCE_DUPLICATE_ALIAS")
)

type topBlock struct {
	name  string
	inner string
}

var trojanExternalRefWords = map[string]bool{
	"include": true, "includes": true, "include_file": true,
	"import": true, "imports": true, "import_file": true,
	"subscription": true, "subscriptions": true, "subscription_url": true,
	"subscribe": true, "external": true, "remote": true,
}

type strictLiveEntry struct {
	Alias       string
	Ordinal     int // 1-based ordinal among live trojan entries
	Fields      []TrojanField
	CertMode    string
	InsecureTLS bool
}

type strictLiveExtraction struct {
	Entries     []strictLiveEntry
	Inputs      []TrojanNodeInput
	AliasCounts map[string]int
	AliasProto  map[string]string
}

type strictSourceExtraction struct {
	Inputs       []TrojanNodeInput
	AliasByBOrd  []string // index 0 is B ordinal 1
	AliasCounts  map[string]int
	AliasProto   map[string]string
	TotalAliases int
}

// scanTopLevelBlocks lexes dae config braces with quote and comment awareness.
// It returns every top-level block's raw inner text and rejects unbalanced
// braces, unexpanded external references, and unterminated strings.
func scanTopLevelBlocks(text string) ([]topBlock, error) {
	var blocks []topBlock
	var topCode strings.Builder
	depth := 0
	inQuote := byte(0)
	escaped := false
	comment := false
	blockName := ""
	blockStart := -1
	for i := 0; i < len(text); i++ {
		c := text[i]
		if comment {
			if c == '\n' {
				comment = false
			}
			continue
		}
		if inQuote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '#' {
			comment = true
			continue
		}
		if c == '\'' || c == '"' {
			inQuote = c
			continue
		}
		if depth == 0 {
			topCode.WriteByte(c)
		}
		switch c {
		case '{':
			if depth == 0 {
				name := identifierBefore(text, i)
				if name == "" {
					return nil, errTrojanLiveSyntax
				}
				blockName = strings.ToLower(name)
				blockStart = i + 1
			}
			depth++
		case '}':
			if depth == 0 {
				return nil, errTrojanLiveSyntax
			}
			depth--
			if depth == 0 {
				if blockStart < 0 {
					return nil, errTrojanLiveSyntax
				}
				blocks = append(blocks, topBlock{name: blockName, inner: text[blockStart:i]})
				blockName = ""
				blockStart = -1
			}
		}
	}
	if inQuote != 0 || depth != 0 {
		return nil, errTrojanLiveSyntax
	}
	if containsExternalRefWord(topCode.String()) {
		return nil, errTrojanLiveExternalRef
	}
	return blocks, nil
}

func identifierBefore(text string, brace int) string {
	j := brace - 1
	for j >= 0 && (text[j] == ' ' || text[j] == '\t') {
		j--
	}
	end := j + 1
	for j >= 0 {
		c := text[j]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			j--
			continue
		}
		break
	}
	return text[j+1 : end]
}

func containsExternalRefWord(code string) bool {
	start := -1
	flush := func(end int) bool {
		if start < 0 {
			return false
		}
		word := strings.ToLower(code[start:end])
		start = -1
		return trojanExternalRefWords[word]
	}
	for i := 0; i < len(code); i++ {
		c := rune(code[i])
		if unicode.IsLetter(c) || unicode.IsDigit(c) || c == '_' {
			if start < 0 {
				start = i
			}
			continue
		}
		if flush(i) {
			return true
		}
	}
	return flush(len(code))
}

// splitNodeAssignment parses one node block line. Quoted values preserve
// #fragment; unquoted values treat # as a dae end-of-line comment.
func splitNodeAssignment(line string) (alias, value string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	i := 0
	skip := func() {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
	}
	skip()
	if i >= len(line) {
		return "", "", false
	}
	if line[i] == '\'' || line[i] == '"' {
		q := line[i]
		i++
		start := i
		closed := false
		for i < len(line) {
			if line[i] == '\\' && i+1 < len(line) {
				i += 2
				continue
			}
			if line[i] == q {
				closed = true
				alias = line[start:i]
				i++
				break
			}
			i++
		}
		if !closed {
			return "", "", false
		}
		skip()
		if i >= len(line) || line[i] != ':' {
			return "", "", false
		}
		i++
	} else {
		start := i
		for i < len(line) && line[i] != ':' {
			i++
		}
		if i >= len(line) {
			return "", "", false
		}
		alias = strings.TrimSpace(line[start:i])
		i++
	}
	if alias == "" {
		return "", "", false
	}
	skip()
	if i >= len(line) || line[i] == '#' {
		return "", "", false
	}
	if line[i] == '\'' || line[i] == '"' {
		q := line[i]
		i++
		start := i
		closed := false
		for i < len(line) {
			if line[i] == '\\' && i+1 < len(line) {
				i += 2
				continue
			}
			if line[i] == q {
				value = line[start:i]
				i++
				closed = true
				break
			}
			i++
		}
		if !closed || value == "" {
			return "", "", false
		}
		skip()
		if i < len(line) && line[i] != '#' {
			return "", "", false
		}
		return alias, value, true
	}
	start := i
	for i < len(line) && line[i] != '#' {
		i++
	}
	value = strings.TrimSpace(line[start:i])
	if value == "" {
		return "", "", false
	}
	return alias, value, true
}

// trojanCertConsistency checks parser skip-cert-verify semantics against the
// adapter's explicit cert_mode. Any disagreement fails closed.
func trojanCertConsistency(node subscriptions.ParsedNode, adapt TrojanAdaptResult) bool {
	parserSkip := false
	if node.ClashMap != nil {
		if v, ok := node.ClashMap["skip-cert-verify"].(bool); ok {
			parserSkip = v
		}
	}
	adapterInsecure := adapt.Metadata.CertMode == TrojanCertModeInsecure
	if adapterInsecure {
		if parserSkip {
			return true
		}
		// Explicit cert_mode is an adapter extension the legacy parser does not
		// model; legacy skip parameters must agree with parser semantics.
		return adapt.Metadata.CertModeSource == "uri_cert_mode"
	}
	return !parserSkip
}

func parseStrictURI(value string) (subscriptions.ParsedNode, error) {
	format, nodes, err := subscriptions.ParseContent([]byte(value))
	if err != nil || format != "plain_uri" || len(nodes) != 1 || nodes[0].Proto == "" {
		return subscriptions.ParsedNode{}, errTrojanLiveURI
	}
	return nodes[0], nil
}

func extractLiveTrojanStrict(live string) (strictLiveExtraction, error) {
	out := strictLiveExtraction{
		AliasCounts: map[string]int{},
		AliasProto:  map[string]string{},
	}
	blocks, err := scanTopLevelBlocks(live)
	if err != nil {
		return out, err
	}
	var nodeBlocks []topBlock
	for _, b := range blocks {
		if b.name == "node" {
			nodeBlocks = append(nodeBlocks, b)
		}
	}
	if len(nodeBlocks) != 1 {
		return out, errTrojanLiveBlockCount
	}
	for _, rawLine := range strings.Split(nodeBlocks[0].inner, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		alias, value, ok := splitNodeAssignment(line)
		if !ok {
			return out, errTrojanLiveLine
		}
		node, err := parseStrictURI(value)
		if err != nil {
			return out, errTrojanLiveURI
		}
		out.AliasCounts[alias]++
		if _, exists := out.AliasProto[alias]; !exists {
			out.AliasProto[alias] = node.Proto
		}
		if node.Proto != "trojan" {
			continue
		}
		adapt, aerr := AdaptTrojanRawURI(value)
		if aerr != nil {
			return out, errTrojanLiveAdapt
		}
		if !trojanCertConsistency(node, adapt) {
			return out, errTrojanLiveConflict
		}
		entry := strictLiveEntry{
			Alias:       alias,
			Ordinal:     len(out.Entries) + 1,
			Fields:      adapt.Fields,
			CertMode:    adapt.Metadata.CertMode,
			InsecureTLS: adapt.Metadata.InsecureTLS,
		}
		out.Entries = append(out.Entries, entry)
		out.Inputs = append(out.Inputs, TrojanNodeInput{
			ID:     "live:" + itoa(entry.Ordinal),
			Fields: adapt.Fields,
		})
	}
	if len(out.AliasCounts) == 0 {
		return out, errTrojanLiveLine
	}
	return out, nil
}

func extractSourceTrojanStrict(snap subscriptions.Snapshot) (strictSourceExtraction, error) {
	out := strictSourceExtraction{
		AliasCounts: map[string]int{},
		AliasProto:  map[string]string{},
	}
	if snap.TrojanSourceIncomplete {
		return out, errTrojanSourceIncomplete
	}
	for _, node := range snap.EnabledRawNodes {
		out.TotalAliases++
		if node.Name != "" {
			out.AliasCounts[node.Name]++
			if _, exists := out.AliasProto[node.Name]; !exists {
				out.AliasProto[node.Name] = node.Proto
			}
		}
		if node.Proto != "trojan" {
			continue
		}
		if node.OriginalURI == "" {
			return out, errTrojanSourceIncomplete
		}
		parsed, err := parseStrictURI(node.OriginalURI)
		if err != nil {
			return out, errTrojanSourceAdapt
		}
		adapt, aerr := AdaptTrojanRawURI(node.OriginalURI)
		if aerr != nil {
			return out, errTrojanSourceAdapt
		}
		if !trojanCertConsistency(parsed, adapt) {
			return out, errTrojanSourceConflict
		}
		bOrd := len(out.Inputs) + 1
		out.Inputs = append(out.Inputs, TrojanNodeInput{
			ID:     "src:" + itoa(bOrd),
			Fields: adapt.Fields,
		})
		out.AliasByBOrd = append(out.AliasByBOrd, node.Name)
	}
	for alias, count := range out.AliasCounts {
		if count > 1 {
			return out, errTrojanSourceAlias
		}
		_ = alias
	}
	return out, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	if n < 0 {
		return "neg"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func proofMapFromSnapshot(live strictLiveExtraction, source strictSourceExtraction, snap TrojanSnapshot) map[string]string {
	proof := map[string]string{}
	for _, pair := range snap.Pairs {
		if pair.AOrdinal < 1 || pair.AOrdinal > len(live.Entries) {
			continue
		}
		if pair.BOrdinal < 1 || pair.BOrdinal > len(source.AliasByBOrd) {
			continue
		}
		entry := live.Entries[pair.AOrdinal-1]
		if live.AliasCounts[entry.Alias] != 1 {
			continue
		}
		bAlias := source.AliasByBOrd[pair.BOrdinal-1]
		if bAlias != "" && source.AliasCounts[bAlias] != 1 {
			continue
		}
		proof[entry.Alias] = entry.CertMode
	}
	return proof
}

// buildTrojanProofFromSnapshot requires strict live extraction and strict
// source extraction from the same source snapshot. Any failure returns an
// empty proof so callers fail closed.
func buildTrojanProofFromSnapshot(live string, snap subscriptions.Snapshot) (map[string]string, TrojanSnapshot, strictLiveExtraction, error) {
	liveExt, err := extractLiveTrojanStrict(live)
	if err != nil {
		return nil, TrojanSnapshot{}, liveExt, err
	}
	srcExt, err := extractSourceTrojanStrict(snap)
	if err != nil {
		return nil, TrojanSnapshot{}, liveExt, err
	}
	ts, serr := BuildTrojanSnapshot(liveExt.Inputs, srcExt.Inputs)
	if serr != nil {
		return nil, ts, liveExt, errors.New(serr.Error())
	}
	return proofMapFromSnapshot(liveExt, srcExt, ts), ts, liveExt, nil
}

// trojanCertState is the in-process proof state used by preview DTOs and the
// auto_safe downgrade guard.
type trojanCertState struct {
	ProofRun    string
	ExtractOK   bool
	AliasProto  map[string]string
	Proof       map[string]string // live alias -> proven cert_mode (unique & matched)
	Bindings    []TrojanBinding
	LiveInputs  []TrojanNodeInput
	LiveAliases strictLiveExtraction
	SourceSnap  subscriptions.Snapshot
	ProofReady  bool
}

type trojanSidecarPayload struct {
	Bindings   []TrojanBinding
	LiveInputs []TrojanNodeInput
}

func (st trojanCertState) certModeFor(alias string, fallback quality.NodeScore) (string, bool) {
	if mode, ok := st.Proof[alias]; ok {
		return mode, true
	}
	if fallback.CertMode != "" && fallback.Name == alias {
		return fallback.CertMode, true
	}
	return "", false
}

func (st trojanCertState) protoFor(alias string, fallback quality.NodeScore) string {
	if p := st.AliasProto[alias]; p != "" {
		return p
	}
	if fallback.Name == alias {
		return fallback.Proto
	}
	return ""
}

func (st trojanCertState) candidateRequiresInsecureProof(alias string, fallback quality.NodeScore) bool {
	if mode, ok := st.certModeFor(alias, fallback); ok {
		return mode == TrojanCertModeInsecure
	}
	// Unknown Trojan candidate is fail-closed; non-Trojan protocols are not
	// certificate downgrades.
	proto := strings.ToLower(strings.TrimSpace(st.protoFor(alias, fallback)))
	return proto == "" || proto == "trojan"
}

func (st trojanCertState) replacedAllProvenInsecure(removed []string) bool {
	if !st.ProofReady || len(removed) == 0 {
		return false
	}
	for _, alias := range removed {
		if st.Proof[alias] != TrojanCertModeInsecure {
			return false
		}
	}
	return true
}

const autoSafeCertGuardReason = "候选使用 cert_mode=insecure，被替换节点未证实为不校验证书的 Trojan，已保留原组，需人工复核"

// autoSafeBlocked evaluates every recommendation against the same hard guard.
func autoSafeBlocked(recs []quality.GroupRecommendation, st trojanCertState, scoresByAlias map[string]quality.NodeScore) (bool, string) {
	for _, r := range recs {
		for _, added := range r.Added {
			score := scoresByAlias[added]
			if !st.candidateRequiresInsecureProof(added, score) {
				continue
			}
			if !st.replacedAllProvenInsecure(r.Removed) {
				return true, autoSafeCertGuardReason
			}
		}
	}
	return false, ""
}

// enrichScoresCert attaches memory-only proof metadata to response scores.
func enrichScoresCert(scores []quality.NodeScore, st trojanCertState) {
	if !st.ProofReady {
		return
	}
	for i := range scores {
		mode, ok := st.Proof[scores[i].Name]
		if !ok || (mode != TrojanCertModeStrict && mode != TrojanCertModeInsecure) {
			// Pin/unknown modes are not enforceable by the Slice A probe cores;
			// never expose them as proven certificate metadata.
			scores[i].CertMode = ""
			scores[i].CertModeSource = ""
			scores[i].InsecureTLS = false
			continue
		}
		scores[i].CertMode = mode
		scores[i].InsecureTLS = mode == TrojanCertModeInsecure
	}
}
