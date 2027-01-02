//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func g2JobVaultDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "vault")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestG2ReadVaultJobFileStrictRejectsAbnormalFiles(t *testing.T) {
	job := strings.Repeat("a", 32)
	nonce := strings.Repeat("b", 32)
	valid := job + " " + nonce + "\n"
	validNoNL := job + " " + nonce

	t.Run("valid", func(t *testing.T) {
		dir := g2JobVaultDir(t)
		if err := os.WriteFile(filepath.Join(dir, "job"), []byte(valid), 0600); err != nil {
			t.Fatal(err)
		}
		j, n, err := readVaultJobFileStrict(dir)
		if err != nil || j != job || n != nonce {
			t.Fatalf("valid job file rejected: %q %q %v", j, n, err)
		}
	})
	t.Run("valid_no_newline", func(t *testing.T) {
		dir := g2JobVaultDir(t)
		if err := os.WriteFile(filepath.Join(dir, "job"), []byte(validNoNL), 0600); err != nil {
			t.Fatal(err)
		}
		if j, n, err := readVaultJobFileStrict(dir); err != nil || j != job || n != nonce {
			t.Fatalf("65-byte job file rejected: %q %q %v", j, n, err)
		}
	})

	bad := []struct {
		name string
		body string
	}{
		{"single_field", job + "\n"},
		{"three_fields", job + " " + nonce + " extra\n"},
		{"two_spaces", job + "  " + nonce + "\n"},
		{"extra_line", valid + nonce + "\n"},
		{"trailing_blank_line", valid + "\n"},
		{"extra_trailing_bytes", valid + "x"},
		{"uppercase", strings.ToUpper(job) + " " + nonce + "\n"},
		{"short_job", strings.Repeat("a", 31) + " " + nonce + "\n"},
		{"short_nonce", job + " " + strings.Repeat("b", 31) + "\n"},
		{"non_hex", strings.Repeat("g", 32) + " " + nonce + "\n"},
		{"empty", ""},
		{"leading_space", " " + job + " " + nonce + "\n"},
		{"tab_separator", job + "\t" + nonce + "\n"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			dir := g2JobVaultDir(t)
			if err := os.WriteFile(filepath.Join(dir, "job"), []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := readVaultJobFileStrict(dir); err == nil {
				t.Fatalf("abnormal job file %q must be rejected", tc.name)
			}
		})
	}

	t.Run("symlink", func(t *testing.T) {
		dir := g2JobVaultDir(t)
		target := filepath.Join(t.TempDir(), "valid-job")
		if err := os.WriteFile(target, []byte(valid), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "job")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readVaultJobFileStrict(dir); err == nil {
			t.Fatal("symlink job file must be rejected")
		}
	})
	t.Run("hardlink_nlink2", func(t *testing.T) {
		dir := g2JobVaultDir(t)
		if err := os.WriteFile(filepath.Join(dir, "job"), []byte(valid), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(dir, "job"), filepath.Join(dir, "job-extra-link")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readVaultJobFileStrict(dir); err == nil {
			t.Fatal("hardlinked job file (nlink>1) must be rejected")
		}
	})
	t.Run("wrong_mode", func(t *testing.T) {
		dir := g2JobVaultDir(t)
		if err := os.WriteFile(filepath.Join(dir, "job"), []byte(valid), 0644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readVaultJobFileStrict(dir); err == nil {
			t.Fatal("job file with wrong mode must be rejected")
		}
	})
	t.Run("directory_instead_of_file", func(t *testing.T) {
		dir := g2JobVaultDir(t)
		if err := os.Mkdir(filepath.Join(dir, "job"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readVaultJobFileStrict(dir); err == nil {
			t.Fatal("directory job entry must be rejected")
		}
	})
}

func g2InitScriptPath(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "openwrt", "daepulse-upgrader.init"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) < 2 {
		t.Fatal("init script too short")
	}
	script := filepath.Join(t.TempDir(), "init-script.sh")
	if err := os.WriteFile(script, []byte(strings.Join(lines[1:], "\n")), 0700); err != nil {
		t.Fatal(err)
	}
	return script
}

func g2RunInitReadJobNonce(t *testing.T, script, jobPath string) (ok bool, job, nonce string) {
	t.Helper()
	harness := `. "$1"; JOB_FILE="$2"; JOB=""; NONCE=""; if read_job_nonce; then printf 'OK %s %s\n' "$JOB" "$NONCE"; else printf 'REJECT\n'; fi`
	out, err := exec.Command("/bin/sh", "-c", harness, "sh", script, jobPath).CombinedOutput()
	if err != nil {
		t.Fatalf("init read_job_nonce harness failed: %v %s", err, out)
	}
	line := strings.TrimRight(string(out), "\n")
	if line == "REJECT" {
		return false, "", ""
	}
	if !strings.HasPrefix(line, "OK ") {
		t.Fatalf("unexpected harness output: %q", line)
	}
	fields := strings.Fields(line)
	if len(fields) != 3 {
		t.Fatalf("unexpected harness fields: %q", line)
	}
	return true, fields[1], fields[2]
}

func TestG2InitReadJobNonceStrictValidation(t *testing.T) {
	script := g2InitScriptPath(t)
	job := strings.Repeat("c", 32)
	nonce := strings.Repeat("d", 32)
	valid := job + " " + nonce + "\n"
	dir := t.TempDir()
	jobPath := filepath.Join(dir, "job")

	if err := os.WriteFile(jobPath, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	ok, j, n := g2RunInitReadJobNonce(t, script, jobPath)
	if !ok || j != job || n != nonce {
		t.Fatalf("valid job file rejected by init: ok=%v j=%q n=%q", ok, j, n)
	}

	bad := []struct {
		name string
		body string
	}{
		{"single_field", job + "\n"},
		{"three_fields", job + " " + nonce + " extra\n"},
		{"two_spaces", job + "  " + nonce + "\n"},
		{"extra_line", valid + nonce + "\n"},
		{"extra_line_no_newline", valid + nonce},
		{"trailing_blank_line", valid + "\n"},
		{"trailing_bytes_no_newline", valid + "x"},
		{"uppercase", strings.ToUpper(job) + " " + nonce + "\n"},
		{"short_job", strings.Repeat("c", 31) + " " + nonce + "\n"},
		{"short_nonce", job + " " + strings.Repeat("d", 31) + "\n"},
		{"non_hex", strings.Repeat("z", 32) + " " + nonce + "\n"},
		{"empty", ""},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(jobPath, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			if ok, j, n := g2RunInitReadJobNonce(t, script, jobPath); ok {
				t.Fatalf("init accepted abnormal job file %q as %q %q", tc.name, j, n)
			}
		})
	}

	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "valid-target")
		if err := os.WriteFile(target, []byte(valid), 0600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "job-link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if ok, _, _ := g2RunInitReadJobNonce(t, script, link); ok {
			t.Fatal("init accepted symlink job file")
		}
	})
	t.Run("directory", func(t *testing.T) {
		d := filepath.Join(dir, "job-dir")
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
		if ok, _, _ := g2RunInitReadJobNonce(t, script, d); ok {
			t.Fatal("init accepted directory as job file")
		}
	})
}
