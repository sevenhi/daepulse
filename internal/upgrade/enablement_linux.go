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

// ErrLocalEnablementUnsupported is returned on non-Linux platforms where the
// Linux dirfd/O_NOFOLLOW enablement check is unavailable (fail-closed).
var ErrLocalEnablementUnsupported = errors.New("local enablement check unsupported on this platform (fail-closed)")

// LocalEnablement is the strict JSON document stored at ProductionEnablementPath.
type LocalEnablement struct {
	Schema       int    `json:"schema"`
	InstallID    string `json:"install_id"`
	UpgraderSHA  string `json:"upgrader_sha256"`
	UpgraderInit string `json:"upgrader_init_sha256"`
}

var enablementInstallIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// checkEnablementAnchors verifies BOTH trust anchors P and R are configured and
// mutually disjoint (no shared public key bytes or key_id).
func checkEnablementAnchors() error {
	pk := productionKeys()
	rk := productionRecoveryKeys()
	if len(pk) == 0 || len(rk) == 0 {
		return fmt.Errorf("%w: P or R production trust anchor unconfigured", ErrLocalEnablement)
	}
	ids := map[string]bool{}
	for _, k := range pk {
		if len(k) != 32 {
			return fmt.Errorf("%w: invalid P key size", ErrLocalEnablement)
		}
		ids[hex.EncodeToString(k)] = true
	}
	for _, k := range rk {
		if len(k) != 32 || ids[hex.EncodeToString(k)] {
			return fmt.Errorf("%w: P and R trust anchors overlap", ErrLocalEnablement)
		}
	}
	return nil
}

// verifyCanonicalPath checks that path is clean, absolute, has no traversal and
// that its parent directory resolves without any symlink alias to the literal path.
func verifyCanonicalPath(path string) (string, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || clean != path || strings.Contains(path, "..") || strings.Contains(path, "//") {
		return "", ErrUnsafeFS
	}
	dir := filepath.Dir(clean)
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || filepath.Clean(resolved) != dir {
		return "", ErrUnsafeFS
	}
	return clean, nil
}

// CheckLocalEnablement verifies the root-only enablement file at credPath using
// dirfd+O_NOFOLLOW directory chain walking, strict JSON token validation (reject
// duplicate/case-folded keys, unknown fields, null, non-literal-1 schema, trailing
// data), P+R anchor separation, and streams SHA-256 of the live upgrader binary
// and init script via non-blocking O_NOFOLLOW regular-file opens.
// Production calls (fixed paths) require wantUID=wantGID=0 and uid=gid=0 mode 0755
// targets. Non-production test paths (outside /etc/daepulse and /usr/libexec and
// /etc/init.d) may supply test uid/gid; all canonical path/mode/FIFO rules apply.
func CheckLocalEnablement(credPath, upgraderBinPath, initScriptPath string, wantUID, wantGID uint32) (LocalEnablement, error) {
	var out LocalEnablement
	if err := checkEnablementAnchors(); err != nil {
		return out, err
	}
	credPath, err := verifyCanonicalPath(credPath)
	if err != nil {
		return out, fmt.Errorf("%w: credential path canonical identity failed", ErrLocalEnablement)
	}
	upgraderBinPath, err = verifyCanonicalPath(upgraderBinPath)
	if err != nil {
		return out, fmt.Errorf("%w: upgrader target path canonical identity failed", ErrLocalEnablement)
	}
	initScriptPath, err = verifyCanonicalPath(initScriptPath)
	if err != nil {
		return out, fmt.Errorf("%w: init target path canonical identity failed", ErrLocalEnablement)
	}

	isProd := credPath == ProductionEnablementPath || upgraderBinPath == EnablementTargetUpgraderPath || initScriptPath == EnablementTargetInitPath
	if isProd {
		// Any reference to a fixed production path requires the EXACT fixed trio.
		if credPath != ProductionEnablementPath || upgraderBinPath != EnablementTargetUpgraderPath ||
			initScriptPath != EnablementTargetInitPath || wantUID != 0 || wantGID != 0 {
			return out, fmt.Errorf("%w: production paths require exact fixed trio and root uid/gid", ErrLocalEnablement)
		}
	}

	dir, err := openRootOnlyChain(filepath.Dir(credPath), wantUID, wantGID)
	if err != nil {
		return out, fmt.Errorf("%w: open dir chain: %v", ErrLocalEnablement, err)
	}
	defer dir.Close()

	// Single owner: os.File owns fd from creation; every error path closes via defer.
	openFlags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(credPath), openFlags, 0)
	if err != nil {
		return out, fmt.Errorf("%w: open credential: %v", ErrLocalEnablement, err)
	}
	f := os.NewFile(uintptr(fd), filepath.Base(credPath))
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Nlink != 1 || uint32(st.Uid) != wantUID || uint32(st.Gid) != wantGID || st.Mode&07777 != 0600 || st.Size <= 0 || st.Size > 64<<10 {
		return out, fmt.Errorf("%w: credential stat failed (regular nlink=1 uid/gid 0600 no special bits)", ErrLocalEnablement)
	}
	// Cross-check fstatat(AT_SYMLINK_NOFOLLOW) inode identity matches opened FD.
	var lst syscall.Stat_t
	if err := fstatatNoFollow(int(dir.Fd()), filepath.Base(credPath), &lst); err != nil ||
		lst.Dev != st.Dev || lst.Ino != st.Ino {
		return out, fmt.Errorf("%w: credential dev/inode mismatch", ErrLocalEnablement)
	}
	raw := make([]byte, st.Size)
	if _, err := io.ReadFull(f, raw); err != nil || !utf8.Valid(raw) {
		return out, fmt.Errorf("%w: credential read/utf8 failed", ErrLocalEnablement)
	}
	doc, ok := strictEnablementJSON(raw)
	if !ok {
		return out, fmt.Errorf("%w: strict JSON rejected", ErrLocalEnablement)
	}
	targetUID, targetGID := wantUID, wantGID
	if isProd {
		targetUID, targetGID = 0, 0
	}
	upSHA, err := hashRegularChecked(upgraderBinPath, targetUID, targetGID)
	if err != nil || upSHA != doc.UpgraderSHA {
		return out, fmt.Errorf("%w: upgrader binary sha/mode/uid check failed (%s)", ErrLocalEnablement, upgraderBinPath)
	}
	initSHA, err := hashRegularChecked(initScriptPath, targetUID, targetGID)
	if err != nil || initSHA != doc.UpgraderInit {
		return out, fmt.Errorf("%w: init script sha/mode/uid check failed (%s)", ErrLocalEnablement, initScriptPath)
	}
	return doc, nil
}

func openRootOnlyChain(path string, wantUID, wantGID uint32) (*os.File, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || clean == "/" || clean != path {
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
		// Always close previous FD before moving on (exactly one owner at all times).
		_ = cur.Close()
		cur = nil
		if oerr != nil {
			return nil, oerr
		}
		cur = next
		st, serr := fstatFD(int(cur.Fd()))
		if serr != nil {
			_ = cur.Close()
			return nil, serr
		}
		// Group/world writable ancestors are only allowed with sticky bit (like /tmp).
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
			(uint32(st.Uid) != wantUID && (uint32(st.Uid) != 0 || i == len(parts)-1)) ||
			(st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0) {
			_ = cur.Close()
			return nil, fmt.Errorf("chain component %s mode=%o uid=%d wantUID=%d: %w", part, st.Mode, st.Uid, wantUID, ErrUnsafeFS)
		}
		// Leaf directory (containing enablement.json) must be exact 0700 (no
		// setuid/setgid/sticky bits), exact wantGID and wantUID.
		if i == len(parts)-1 {
			if uint32(st.Uid) != wantUID || uint32(st.Gid) != wantGID || st.Mode&07777 != 0700 {
				_ = cur.Close()
				return nil, fmt.Errorf("leaf %s mode=%o uid=%d gid=%d: %w", part, st.Mode, st.Uid, st.Gid, ErrUnsafeFS)
			}
		}
	}
	// Confirm opened dir FD resolves to the exact canonical path (no symlink alias).
	if link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", int(cur.Fd()))); err != nil || filepath.Clean(link) != clean {
		_ = cur.Close()
		return nil, fmt.Errorf("leaf resolved path mismatch %q != %q: %w", link, clean, ErrUnsafeFS)
	}
	return cur, nil
}

func strictEnablementJSON(raw []byte) (LocalEnablement, bool) {
	var out LocalEnablement
	if len(raw) == 0 || bytes.ContainsRune(raw, 0) {
		return out, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return out, false
	}
	seen := map[string]bool{}
	allowed := map[string]string{"schema": "num", "install_id": "str", "upgrader_sha256": "str", "upgrader_init_sha256": "str"}
	for dec.More() {
		kt, err := dec.Token()
		ks, ok := kt.(string)
		if err != nil || !ok || seen[ks] || seen[strings.ToLower(ks)] {
			return out, false
		}
		seen[ks] = true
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
			// Exact literal integer token "1" ONLY: reject 0, 1.0, 1.5, 1e0, etc.
			n, ok := vt.(json.Number)
			if !ok || n.String() != "1" {
				return out, false
			}
			out.Schema = 1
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

// hashRegularChecked opens a target file with O_RDONLY|O_NOFOLLOW|O_NONBLOCK and
// verifies regular file, nlink=1, exact uid/gid and exact mode&07777==0755.
// Any directory walk or permission error fails closed (no fallback branch).
func hashRegularChecked(path string, wantUID, wantGID uint32) (string, error) {
	dir, err := openTargetDirChain(filepath.Dir(path), wantUID)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), filepath.Base(path))
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 ||
		uint32(st.Uid) != wantUID || uint32(st.Gid) != wantGID || st.Mode&07777 != 0755 {
		return "", ErrUnsafeFS
	}
	var lst syscall.Stat_t
	if fstatatNoFollow(int(dir.Fd()), filepath.Base(path), &lst) != nil ||
		lst.Mode&syscall.S_IFMT != syscall.S_IFREG || lst.Dev != st.Dev || lst.Ino != st.Ino {
		return "", ErrUnsafeFS
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if err != nil || n != st.Size || n > 64<<20 {
		return "", ErrUnsafeFS
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashRegularNoFollow is retained for test fixture setup hashing (0755 root/test).
func hashRegularNoFollow(path string) (string, error) {
	dir, err := openTargetDirChain(filepath.Dir(path), 0)
	if err != nil {
		// Fixture helper under non-root uid: still dirfd+O_NOFOLLOW, without uid=0
		// restriction on ancestors, but never any non-dirfd fallback.
		dir, err = openTargetDirChain(filepath.Dir(path), uint32(os.Geteuid()))
		if err != nil {
			return "", err
		}
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), filepath.Base(path))
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Mode&07777 != 0755 {
		return "", ErrUnsafeFS
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 64<<20+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// openTargetDirChain walks path components strictly via O_NOFOLLOW dirfds.
// Ancestor dirs must be root or wantUID owned, not group/world writable unless sticky.
func openTargetDirChain(path string, wantUID uint32) (*os.File, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || clean == "/" {
		return nil, ErrUnsafeFS
	}
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	cur := os.NewFile(uintptr(rootFD), "/")
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		next, oerr := OpenDirAt(cur, part)
		_ = cur.Close()
		cur = nil
		if oerr != nil {
			return nil, oerr
		}
		cur = next
		st, serr := fstatFD(int(cur.Fd()))
		if serr != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
			(uint32(st.Uid) != wantUID && uint32(st.Uid) != 0) ||
			(st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0) {
			_ = cur.Close()
			return nil, ErrUnsafeFS
		}
	}
	if link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", int(cur.Fd()))); err != nil || filepath.Clean(link) != clean {
		_ = cur.Close()
		return nil, ErrUnsafeFS
	}
	return cur, nil
}
