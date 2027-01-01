package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMT6000FirstInstallScriptVerificationGate(t *testing.T) {
	root := must(filepath.Abs("../.."))
	scriptSrc := filepath.Join(root, "ops", "mt6000-first-install")
	if out, err := exec.Command("sh", "-n", scriptSrc).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v: %s", err, out)
	}
	newMaterial := func(t *testing.T) (dir, script, helper string) {
		t.Helper()
		dir = t.TempDir()
		done(os.Chmod(dir, 0755))
		script = filepath.Join(dir, "mt6000-first-install")
		write(script, file(scriptSrc, 1<<20))
		done(os.Chmod(script, 0755))
		helper = filepath.Join(dir, "daepulse-first-install-linux-arm64")
		// If the script ever executes any package payload before verification,
		// this marker is created and the test fails.
		write(helper, []byte("#!/bin/sh\necho EXECUTED > \"$(dirname -- \"$0\")/payload-executed\"\nexit 0\n"))
		done(os.Chmod(helper, 0755))
		write(filepath.Join(dir, "receipt.json"), []byte("{\"schema\":1}\n"))
		return dir, script, helper
	}
	newVerifier := func(t *testing.T, exitCode int) (path, log string) {
		t.Helper()
		d := t.TempDir()
		done(os.Chmod(d, 0755))
		path = filepath.Join(d, "release-tool")
		log = filepath.Join(d, "calls.log")
		write(path, []byte("#!/bin/sh\nprintf '%s|%s\\n' \"$1\" \"$2\" >> \"$CALL_LOG\"\nexit "+string(rune('0'+exitCode))+"\n"))
		done(os.Chmod(path, 0755))
		return path, log
	}
	run := func(t *testing.T, script, verifier, log string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command("sh", append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "CALL_LOG="+log)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("verify-only-success-no-exec", func(t *testing.T) {
		dir, script, _ := newMaterial(t)
		verifier, log := newVerifier(t, 0)
		out, err := run(t, script, verifier, log, "--verify-only", verifier)
		if err != nil {
			t.Fatalf("verify-only failed: %v: %s", err, out)
		}
		check(strings.Contains(out, "verified-ok"), "verified-ok output")
		calls := string(file(scriptLog(log), 1<<20))
		check(calls == "verify-device-material-13|"+dir+"\n", "verifier args: "+calls)
		if _, e := os.Stat(filepath.Join(dir, "payload-executed")); !os.IsNotExist(e) {
			t.Fatal("payload executed before/without verification")
		}
	})
	t.Run("verifier-failure-blocks-exec", func(t *testing.T) {
		dir, script, _ := newMaterial(t)
		verifier, log := newVerifier(t, 1)
		out, err := run(t, script, verifier, log, "--verify-only", verifier)
		if err == nil || !strings.Contains(out, "verification FAILED") {
			t.Fatalf("expected verification failure, err=%v out=%s", err, out)
		}
		if _, e := os.Stat(filepath.Join(dir, "payload-executed")); !os.IsNotExist(e) {
			t.Fatal("payload executed after verifier failure")
		}
	})
	t.Run("missing-receipt-before-verifier", func(t *testing.T) {
		dir, script, _ := newMaterial(t)
		done(os.Remove(filepath.Join(dir, "receipt.json")))
		verifier, log := newVerifier(t, 0)
		out, err := run(t, script, verifier, log, "--verify-only", verifier)
		if err == nil || !strings.Contains(out, "material input missing") {
			t.Fatalf("expected receipt rejection, err=%v out=%s", err, out)
		}
		if _, e := os.Stat(log); !os.IsNotExist(e) {
			t.Fatal("verifier called despite missing receipt")
		}
	})
	t.Run("symlink-receipt-before-verifier", func(t *testing.T) {
		dir, script, _ := newMaterial(t)
		actual := filepath.Join(t.TempDir(), "receipt-real.json")
		write(actual, []byte("{\"schema\":1}\n"))
		done(os.Remove(filepath.Join(dir, "receipt.json")))
		done(os.Symlink(actual, filepath.Join(dir, "receipt.json")))
		verifier, log := newVerifier(t, 0)
		out, err := run(t, script, verifier, log, "--verify-only", verifier)
		if err == nil || !strings.Contains(out, "material input missing") {
			t.Fatalf("expected symlink rejection, err=%v out=%s", err, out)
		}
		if _, e := os.Stat(log); !os.IsNotExist(e) {
			t.Fatal("verifier called despite symlink receipt")
		}
	})
	t.Run("verifier-inside-material-rejected", func(t *testing.T) {
		dir, script, _ := newMaterial(t)
		inside := filepath.Join(dir, "fake-verifier")
		write(inside, []byte("#!/bin/sh\nexit 0\n"))
		done(os.Chmod(inside, 0755))
		out, err := run(t, script, inside, filepath.Join(dir, "calls.log"), "--verify-only", inside)
		if err == nil || !strings.Contains(out, "inside untrusted material directory") {
			t.Fatalf("expected inside-material rejection, err=%v out=%s", err, out)
		}
	})
	t.Run("bad-args-rejected", func(t *testing.T) {
		_, script, _ := newMaterial(t)
		verifier, log := newVerifier(t, 0)
		out, err := run(t, script, verifier, log, "--verify-only")
		if err == nil || !strings.Contains(out, "requires exactly one") {
			t.Fatalf("expected arg rejection, err=%v out=%s", err, out)
		}
	})
}

func scriptLog(p string) string {
	if _, e := os.Stat(p); e != nil {
		return filepath.Join(filepath.Dir(p), "missing-calls.log")
	}
	return p
}
