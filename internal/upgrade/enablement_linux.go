//go:build linux

package upgrade

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	// ProductionEnablementPath is the fixed local enablement credential file.
	// It lives beside operations.json inside /etc/daepulse/upgrade (root:root 0700).
	ProductionEnablementPath = "/etc/daepulse/upgrade/enablement.json"
	// EnablementTargetUpgraderPath and EnablementTargetInitPath are the exact two
	// deliverable files bound by the enablement credential (NOT panel SHA).
	EnablementTargetUpgraderPath = "/usr/libexec/daepulse-upgrader"
	EnablementTargetInitPath     = "/etc/init.d/daepulse-upgrader"
)

var ErrLocalEnablement = errors.New("local enablement credential invalid or target SHA mismatch (fail-closed)")

// LocalEnablement is the strict JSON document stored at ProductionEnablementPath.
type LocalEnablement struct {
	Schema       int    `json:"schema"`
	InstallID    string `json:"install_id"`
	UpgraderSHA  string `json:"upgrader_sha256"`
	UpgraderInit string `json:"upgrader_init_sha256"`
}

var enablementInstallIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// CheckLocalEnablement verifies the root-only enablement file at credPath using
// dirfd+O_NOFOLLOW directory chain walking, strict JSON token validation (reject
// duplicate/case-folded keys, unknown fields, null, empty array, trailing data)
// and then streams SHA-256 of the live upgrader binary and init script via
// O_NOFOLLOW regular-file opens comparing to the declared values.
// wantUID defaults to 0 (root); pass non-zero in tests rooted under t.TempDir().
func CheckLocalEnablement(credPath, upgraderBinPath, initScriptPath string, wantUID, wantGID uint32) (LocalEnablement, error) {
	var out LocalEnablement
	dir, err := openRootOnlyChain(filepath.Dir(credPath), wantUID, wantGID)
	if err != nil {
		return out, fmt.Errorf("%w: open dir chain: %v", ErrLocalEnablement, err)
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(credPath), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return out, fmt.Errorf("%w: open credential: %v", ErrLocalEnablement, err)
	}
	f := os.NewFile(uintptr(fd), filepath.Base(credPath))
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Nlink != 1 || uint32(st.Uid) != wantUID || uint32(st.Gid) != wantGID || st.Mode&0777 != 0600 || st.Size <= 0 || st.Size > 64<<10 {
		return out, fmt.Errorf("%w: credential stat failed (regular nlink=1 uid/gid 0600)", ErrLocalEnablement)
	}
	raw := make([]byte, st.Size)
	if _, err := io.ReadFull(f, raw); err != nil || !utf8.Valid(raw) {
		return out, fmt.Errorf("%w: credential read/utf8 failed", ErrLocalEnablement)
	}
	doc, ok := strictEnablementJSON(raw)
	if !ok {
		return out, fmt.Errorf("%w: strict JSON rejected", ErrLocalEnablement)
	}
	upSHA, err := hashRegularNoFollow(upgraderBinPath)
	if err != nil || upSHA != doc.UpgraderSHA {
		return out, fmt.Errorf("%w: upgrader binary sha mismatch (%s)", ErrLocalEnablement, upgraderBinPath)
	}
	initSHA, err := hashRegularNoFollow(initScriptPath)
	if err != nil || initSHA != doc.UpgraderInit {
		return out, fmt.Errorf("%w: init script sha mismatch (%s)", ErrLocalEnablement, initScriptPath)
	}
	return doc, nil
}

func openRootOnlyChain(path string, wantUID, wantGID uint32) (*os.File, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || clean == "/" {
		return nil, ErrUnsafeFS
	}
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	cur := os.NewFile(uintptr(rootFD), "/")
	parts := strings.Split(strings.TrimPrefix(clean, "/"), string(filepath.Separator))
	for i, part := range parts {
		next, oerr := OpenDirAt(cur, part)
		_ = cur.Close()
		if oerr != nil {
			return nil, oerr
		}
		cur = next
		st, serr := fstatFD(int(cur.Fd()))
		// Group/world writable ancestors are only allowed with sticky bit (like /tmp).
		if serr != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
			(uint32(st.Uid) != wantUID && (uint32(st.Uid) != 0 || i == len(parts)-1)) ||
			(st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0) {
			_ = cur.Close()
			return nil, fmt.Errorf("chain component %s mode=%o uid=%d wantUID=%d: %w", part, st.Mode, st.Uid, wantUID, ErrUnsafeFS)
		}
		// Leaf directory (containing enablement.json) must be exact 0700 and wantGID;
		// root /etc/daepulse/upgrade is root:root (or explicit test gid) 0700.
		if i == len(parts)-1 {
			if uint32(st.Gid) != wantGID || st.Mode&0777 != 0700 {
				_ = cur.Close()
				return nil, fmt.Errorf("leaf %s mode=%o gid=%d: %w", part, st.Mode, st.Gid, ErrUnsafeFS)
			}
		}
	}
	return cur, nil
}

func strictEnablementJSON(raw []byte) (LocalEnablement, bool) {
	var out LocalEnablement
	if len(raw) == 0 || bytes.ContainsRune(raw, 0) {
		return out, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return out, false
	}
	seen := map[string]bool{}
	allowed := map[string]string{"schema": "num", "install_id": "str", "upgrader_sha256": "str", "upgrader_init_sha256": "str"}
	for dec.More() {
		kt, err := dec.Token()
		ks, ok := kt.(string)
		if err != nil || !ok || seen[strings.ToLower(ks)] {
			return out, false
		}
		seen[strings.ToLower(ks)] = true
		if _, known := allowed[ks]; !known {
			return out, false
		}
		vt, err := dec.Token()
		if err != nil || vt == nil {
			return out, false // reject null explicitly
		}
		switch allowed[ks] {
		case "num":
			f, ok := vt.(float64)
			if !ok || f != 1 {
				return out, false
			}
		case "str":
			s, ok := vt.(string)
			if !ok {
				return out, false
			}
			switch ks {
			case "install_id":
				out.InstallID = s
			case "upgrader_sha256":
				out.UpgraderSHA = s
			case "upgrader_init_sha256":
				out.UpgraderInit = s
			}
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return out, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return out, false
	}
	if len(seen) != 4 || !enablementInstallIDRE.MatchString(out.InstallID) || strings.Contains(out.InstallID, "..") ||
		!hex64.MatchString(out.UpgraderSHA) || !hex64.MatchString(out.UpgraderInit) {
		return out, false
	}
	return out, true
}

func hashRegularNoFollow(path string) (string, error) {
	dir, err := OpenDirWalkNoFollow(filepath.Dir(path), 0755, 0700, 0750)
	if err != nil {
		// Fallback for test temp dirs with sticky parents or looser ancestor modes.
		return hashRegularFallback(path)
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), filepath.Base(path))
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return "", ErrUnsafeFS
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if err != nil || n != st.Size || n > 64<<20 {
		return "", ErrUnsafeFS
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashRegularFallback(path string) (string, error) {
	// Open parent components with O_NOFOLLOW via dirfd walk (no perm restriction on ancestors).
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	cur := os.NewFile(uintptr(rootFD), "/")
	defer cur.Close()
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		next, oerr := OpenDirAt(cur, part)
		if oerr != nil {
			return "", oerr
		}
		_ = cur.Close()
		cur = next
	}
	fd, err := syscall.Openat(int(cur.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), filepath.Base(path))
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return "", ErrUnsafeFS
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if err != nil || n != st.Size || n > 64<<20 {
		return "", ErrUnsafeFS
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
