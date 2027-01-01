//go:build linux

package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runtimeGC() { runtime.GC() }

func TestEnablementSpecialBitsFIFOSchemaTargetsAndFDStability(t *testing.T) {
	credDir, credPath, upgBin, initFile, doc := setupEnablementFixture(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	rawDoc, _ := json.Marshal(doc)

	// 1. Credential special bits setuid/setgid/sticky rejected despite 0600.
	for _, m := range []os.FileMode{os.ModeSetuid | 0o600, os.ModeSetgid | 0o600, os.ModeSticky | 0o600, 0o644} {
		_ = os.Chmod(credPath, m)
		if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
			t.Fatalf("cred mode %o must fail, got %v", m, err)
		}
	}
	_ = os.Chmod(credPath, 0600)

	// 2. Leaf dir special bits (setgid 2700 / sticky 1700) rejected.
	for _, m := range []os.FileMode{os.ModeSetgid | 0o700, os.ModeSticky | 0o700} {
		_ = os.Chmod(credDir, m)
		if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
			t.Fatalf("dir mode %o must fail, got %v", m, err)
		}
	}
	_ = os.Chmod(credDir, 0700)

	// 3. Schema non-literal-1 rejected (0, 1.5, 1.0, 1e0).
	for _, s := range []string{"0", "1.5", "1.0", "1e0"} {
		bad := strings.Replace(string(rawDoc), `"schema":1`, `"schema":`+s, 1)
		_ = os.WriteFile(credPath, []byte(bad), 0600)
		_ = os.Chmod(credPath, 0600)
		if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
			t.Fatalf("schema=%s must fail, got %v", s, err)
		}
	}
	// Literal 1 still passes.
	_ = os.WriteFile(credPath, rawDoc, 0600)
	_ = os.Chmod(credPath, 0600)

	// 4. Target mode 0750 or 04755 or setgid 2755 rejected.
	for _, m := range []os.FileMode{0o750, os.ModeSetuid | 0o755, os.ModeSetgid | 0o755, os.ModeSticky | 0o755} {
		_ = os.Chmod(upgBin, m)
		if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
			t.Fatalf("upgrader mode %o must fail, got %v", m, err)
		}
	}
	_ = os.Chmod(upgBin, 0755)
	_ = os.Chmod(initFile, os.ModeSticky|0o755)
	if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
		t.Fatalf("init sticky bit must fail, got %v", err)
	}
	_ = os.Chmod(initFile, 0755)

	// 5. Target non-root owner check: pass mismatched target UID expectation via
	// wantUID on non-root-owned target is already covered; verify direct
	// hashRegularChecked rejects a file owned by a different uid/gid when checkable.
	if uid == 0 {
		// Running as root: chown target to nobody (65534) and expect rejection.
		if err := os.Chown(upgBin, 65534, 65534); err == nil {
			defer func() { _ = os.Chown(upgBin, 0, 0) }()
			if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
				t.Fatalf("chowned non-root upgrader must fail even with prod paths semantics, got %v", err)
			}
		}
	}
	// Non-root target owner (current user non-root) when target UID expectation is 0:
	// validate helper directly with mismatched wantUID.
	if _, err := hashRegularChecked(upgBin, uid+1, gid); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("hashRegularChecked with wrong wantUID must fail, got %v", err)
	}

	// 6. FIFO at credential path AND at target binary path: non-blocking reject quickly.
	_ = os.Remove(credPath)
	if err := syscall.Mkfifo(credPath, 0600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, ferr := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid)
	if elapsed := time.Since(start); ferr == nil || elapsed > 500*time.Millisecond {
		t.Fatalf("FIFO credential must fail immediately without blocking, err=%v elapsed=%v", ferr, elapsed)
	}
	_ = os.Remove(credPath)
	_ = os.WriteFile(credPath, rawDoc, 0600)
	_ = os.Chmod(credPath, 0600)

	fifoBin := filepath.Join(filepath.Dir(upgBin), "fifo-upgrader")
	if err := syscall.Mkfifo(fifoBin, 0755); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if _, err := hashRegularChecked(fifoBin, uid, gid); err == nil || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("FIFO target must fail non-blocking, err=%v elapsed=%v", err, time.Since(start))
	}

	// 7. Canonical path traversal / symlink alias rejected (target path symlinked parent).
	aliasDir := filepath.Join(filepath.Dir(credDir), "alias-etc")
	if err := os.Symlink(credDir, aliasDir); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckLocalEnablement(filepath.Join(aliasDir, "enablement.json"), upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
		t.Fatalf("symlink-aliased cred parent path must fail, got %v", err)
	}

	// 8. FD stability across hundreds of success + failure iterations.
	// Warm up once before baseline measurement.
	_, _ = CheckLocalEnablement(credPath, upgBin, initFile, uid, gid)
	_, _ = CheckLocalEnablement(filepath.Join(aliasDir, "enablement.json"), upgBin, initFile, uid, gid)
	_ = os.Chmod(credPath, 0644)
	_, _ = CheckLocalEnablement(credPath, upgBin, initFile, uid, gid)
	_ = os.Chmod(credPath, 0600)
	baseFDs := countOpenFDs(t)
	for i := 0; i < 300; i++ {
		// 1/3 valid, 1/3 bad-perm failure, 1/3 missing-file failure, plus alias fail.
		switch i % 4 {
		case 0:
			if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); err != nil {
				t.Fatalf("iter %d expected pass: %v", i, err)
			}
		case 1:
			_ = os.Chmod(credPath, 0644)
			_, _ = CheckLocalEnablement(credPath, upgBin, initFile, uid, gid)
			_ = os.Chmod(credPath, 0600)
		case 2:
			_, _ = CheckLocalEnablement(credPath+".missing", upgBin, initFile, uid, gid)
		case 3:
			_, _ = CheckLocalEnablement(filepath.Join(aliasDir, "enablement.json"), upgBin, initFile, uid, gid)
		}
	}
	// GC may finalize unrelated test objects; FD count of our own dir/file handles
	// must not grow (allow small slack for runtime internal pollers).
	runtimeGC()
	if after := countOpenFDs(t); after > baseFDs+2 {
		t.Fatalf("FD count grew from %d to %d across 1200 open attempts", baseFDs, after)
	}
}
