//go:build linux

package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"syscall"
	"time"
)

// strictOpsClearObject validates top-level {seq, phases} rejecting duplicate or
// case-folded keys, null values, unknown keys and trailing data.
func strictOpsClearObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return nil, errors.New("top-level must be object")
	}
	seen := map[string]bool{}
	out := map[string]json.RawMessage{}
	for dec.More() {
		kt, err := dec.Token()
		ks, ok := kt.(string)
		if err != nil || !ok || (ks != "seq" && ks != "phases") {
			return nil, errors.New("unknown or invalid top-level key")
		}
		lower := strings.ToLower(ks)
		if seen[lower] {
			return nil, errors.New("duplicate key")
		}
		seen[lower] = true
		var v json.RawMessage
		if dec.Decode(&v) != nil || string(v) == "null" {
			return nil, errors.New("null or invalid value")
		}
		if ks == "phases" {
			if err := strictOpsClearPhases(v); err != nil {
				return nil, err
			}
		}
		out[ks] = v
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, errors.New("unterminated object")
	}
	if t, err := dec.Token(); err != io.EOF || t != nil {
		return nil, errors.New("trailing data")
	}
	if _, ok := out["seq"]; !ok {
		return nil, errors.New("missing seq")
	}
	if _, ok := out["phases"]; !ok {
		return nil, errors.New("missing phases")
	}
	return out, nil
}

func strictOpsClearPhases(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return errors.New("phases must be non-null object")
	}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		ks, ok := kt.(string)
		if err != nil || !ok || ks == "" || !identifier.MatchString(ks) {
			return errors.New("invalid phase key")
		}
		lower := strings.ToLower(ks)
		if seen[lower] {
			return errors.New("duplicate phase key")
		}
		seen[lower] = true
		vt, err := dec.Token()
		if err != nil {
			return errors.New("invalid phase value")
		}
		if _, ok := vt.(string); !ok {
			return errors.New("phase value must be string")
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return errors.New("unterminated phases object")
	}
	if t, err := dec.Token(); err != io.EOF || t != nil {
		return errors.New("trailing data in phases")
	}
	return nil
}

// ClearOpsManualFailureAt unlocks ONLY the expected job's
// failed_manual_required entry in the strict production operations.json at
// dirPath (0700, wantUID), atomically mapping it to aborted_recovered while
// KEEPING every operation ID in phases (anti-replay preserved). `expectedJob`
// is mandatory and must be a full 32-hex opaque ID whose current phase is
// exactly failed_manual_required; missing/mismatched values are rejected so an
// unrelated failure is never cleared. A redacted audit record (opaque job ID,
// phases, timestamp; no tokens/nonces/secrets) is persisted beside it.
func ClearOpsManualFailureAt(dirPath string, wantUID uint32, expectedJob ...string) error {
	if len(expectedJob) != 1 || !identifier.MatchString(expectedJob[0]) {
		return errors.New("clear-manual-failure requires one full 32-hex expected job id")
	}
	job := expectedJob[0]
	dir, err := OpenChainDirUID(dirPath, 0700, wantUID)
	if err != nil {
		return err
	}
	defer dir.Close()

	fd, err := syscall.Openat(int(dir.Fd()), "operations.lock", syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	lf := os.NewFile(uintptr(fd), "operations.lock")
	defer func() {
		_ = syscall.Flock(int(fd), syscall.LOCK_UN)
		_ = lf.Close()
	}()
	var lst syscall.Stat_t
	if syscall.Fstat(fd, &lst) != nil || lst.Mode&syscall.S_IFMT != syscall.S_IFREG || lst.Nlink != 1 || uint32(lst.Uid) != wantUID || lst.Mode&07777 != 0600 {
		return ErrUnsafeFS
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			return err
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("operations.lock timeout clearing manual failure")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := VerifyReopenedIdentityAt(dir, "operations.lock", lf); err != nil {
		return ErrUnsafeFS
	}

	raw, rerr := ReadFileAtNoFollow(dir, "operations.json", 64<<10, wantUID, 0600)
	if rerr != nil {
		return rerr
	}
	fields, ok := strictOpsClearFields(raw)
	if !ok {
		return errors.New("operations.json corrupt (strict schema rejected)")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc struct {
		Seq    uint64            `json:"seq"`
		Phases map[string]string `json:"phases"`
	}
	if err := dec.Decode(&doc); err != nil || doc.Phases == nil {
		return errors.New("operations.json corrupt decode")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("operations.json trailing tokens")
	}
	_ = fields
	// Condition validation: only the explicitly expected failed job may clear.
	if doc.Phases[job] != "failed_manual_required" {
		return fmt.Errorf("expected job %s is not in failed_manual_required phase", job)
	}
	doc.Phases[job] = "aborted_recovered"
	if doc.Seq == math.MaxUint64 {
		return errors.New("operations.json seq overflow (MaxUint64); refusing to wrap")
	}
	doc.Seq++
	out, merr := json.Marshal(doc)
	if merr != nil {
		return merr
	}
	if len(out) == 0 || len(out) > 64<<10 {
		return fmt.Errorf("re-encoded operations.json size %d exceeds 64KiB limit; refusing write", len(out))
	}
	// Persist the audit intent/record FIRST, while still holding the exclusive
	// operations.lock and BEFORE rewriting operations.json (releasing the lock).
	// Audit-write failure leaves operations.json in failed_manual_required so a
	// retry is safe and no lock is released early.
	audit, _ := json.Marshal(struct {
		Schema        string `json:"schema"`
		Action        string `json:"action"`
		Job           string `json:"job_id"`
		PreviousPhase string `json:"previous_phase"`
		NewPhase      string `json:"new_phase"`
		ClearedAt     string `json:"cleared_at"`
	}{"manual-clear-audit-v1", "clear-manual-failure-ops", job, "failed_manual_required", "aborted_recovered", time.Now().UTC().Format(time.RFC3339Nano)})
	if err := AtomicInstallAt(dir, "manual-clear-audit.json", audit, 0600); err != nil {
		return fmt.Errorf("operations manual-clear audit persist failed (lock retained): %w", err)
	}
	if err := FsyncDir(dir); err != nil {
		return fmt.Errorf("operations manual-clear audit sync failed (lock retained): %w", err)
	}
	if err := AtomicInstallAt(dir, "operations.json", out, 0600); err != nil {
		return err
	}
	return FsyncDir(dir)
}

func strictOpsClearFields(raw []byte) (map[string]json.RawMessage, bool) {
	m, err := strictOpsClearObject(raw)
	return m, err == nil
}
