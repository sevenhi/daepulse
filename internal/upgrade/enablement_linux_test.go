//go:build linux

package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func setupEnablementFixture(t *testing.T) (credDir, credPath, upgBin, initFile string, doc LocalEnablement) {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	credDir = filepath.Join(base, "etc", "daepulse", "upgrade")
	if err := os.MkdirAll(credDir, 0700); err != nil {
		t.Fatal(err)
	}
	for p := credDir; p != base && len(p) > len(base); p = filepath.Dir(p) {
		_ = os.Chmod(p, 0700)
	}
	_ = os.Chmod(base, 0700)
	upgDir := filepath.Join(base, "usr", "libexec")
	iniDir := filepath.Join(base, "etc", "init.d")
	if err := os.MkdirAll(upgDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(iniDir, 0755); err != nil {
		t.Fatal(err)
	}
	upgBin = filepath.Join(upgDir, "daepulse-upgrader")
	initFile = filepath.Join(iniDir, "daepulse-upgrader")
	upgBytes := []byte("FAKE_UPGRADER_ELF")
	initBytes := []byte("#!/bin/sh\n")
	if err := os.WriteFile(upgBin, upgBytes, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(initFile, initBytes, 0755); err != nil {
		t.Fatal(err)
	}
	upSHA, err := hashRegularNoFollow(upgBin)
	if err != nil {
		t.Fatal(err)
	}
	inSHA, err := hashRegularNoFollow(initFile)
	if err != nil {
		t.Fatal(err)
	}
	doc = LocalEnablement{Schema: 1, InstallID: "inst-abc1", UpgraderSHA: upSHA, UpgraderInit: inSHA}
	credPath = filepath.Join(credDir, "enablement.json")
	writeEnablementDoc(t, credPath, doc)
	return
}

func writeEnablementDoc(t *testing.T, path string, doc LocalEnablement) {
	t.Helper()
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckLocalEnablementStrictValidation(t *testing.T) {
	credDir, credPath, upgBin, initFile, doc := setupEnablementFixture(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); err != nil {
		t.Fatalf("valid enablement must pass: %v", err)
	}

	// Bad perm 0644 -> fail.
	_ = os.Chmod(credPath, 0644)
	if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
		t.Fatalf("0644 credential must fail, got %v", err)
	}
	// Bad group ownership -> fail when wantGID differs.
	_ = os.Chmod(credPath, 0600)
	if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid+1); !errors.Is(err, ErrLocalEnablement) {
		t.Fatalf("wrong gid must fail, got %v", err)
	}
	// Hardlink nlink=2 -> fail.
	_ = os.Link(credPath, filepath.Join(credDir, "second-link.json"))
	if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
		t.Fatalf("nlink=2 credential must fail, got %v", err)
	}
	_ = os.Remove(filepath.Join(credDir, "second-link.json"))

	// Symlink credential -> fail.
	sym := filepath.Join(credDir, "sym.json")
	_ = os.Symlink(credPath, sym)
	if _, err := CheckLocalEnablement(sym, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
		t.Fatalf("symlink credential must fail, got %v", err)
	}

	// Directory mode 0755 instead of 0700 -> fail.
	_ = os.Chmod(credDir, 0755)
	if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
		t.Fatalf("0755 dir must fail, got %v", err)
	}
	_ = os.Chmod(credDir, 0700)

	// Strict JSON cases.
	for _, badRaw := range []string{
		`{"schema":1,"schema":2,"install_id":"a","upgrader_sha256":"` + doc.UpgraderSHA + `","upgrader_init_sha256":"` + doc.UpgraderInit + `"}`,
		`{"Schema":1,"install_id":"a","upgrader_sha256":"` + doc.UpgraderSHA + `","upgrader_init_sha256":"` + doc.UpgraderInit + `"}`,
		`{"schema":1,"install_id":null,"upgrader_sha256":"` + doc.UpgraderSHA + `","upgrader_init_sha256":"` + doc.UpgraderInit + `"}`,
		`{"schema":1,"install_id":"a","upgrader_sha256":"` + doc.UpgraderSHA + `","upgrader_init_sha256":"` + doc.UpgraderInit + `","extra":1}`,
		`{"schema":1,"install_id":"a","upgrader_sha256":"` + doc.UpgraderSHA + `","upgrader_init_sha256":"` + doc.UpgraderInit + `"} {}`,
		`[]`,
	} {
		if err := os.WriteFile(credPath, []byte(badRaw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
			t.Fatalf("bad JSON %s must fail, got %v", badRaw, err)
		}
	}

	// Valid JSON but target SHA mismatch (modify upgrader binary).
	writeEnablementDoc(t, credPath, doc)
	_ = os.WriteFile(upgBin, []byte("MODIFIED_UPGRADER"), 0755)
	if _, err := CheckLocalEnablement(credPath, upgBin, initFile, uid, gid); !errors.Is(err, ErrLocalEnablement) {
		t.Fatalf("upgrader sha mismatch must fail, got %v", err)
	}
}
