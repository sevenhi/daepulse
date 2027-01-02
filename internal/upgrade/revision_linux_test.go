package upgrade

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"
)

// This helper runs in a separate copy of the Go test executable. It
// inherits no vault FD. It never launches or inspects a host service.
type childRequest struct {
	Loc      locator
	Ack      ack
	Now      time.Time
	ReadOnly bool
	Crash    string
}

func TestAckProcess(t *testing.T) {
	if os.Getenv("DAEPULSE_FIXTURE_CHILD") != "1" {
		return
	}
	var req childRequest
	if json.NewDecoder(os.Stdin).Decode(&req) != nil {
		t.Fatal("input")
	}
	v, e := reopen(req.Loc)
	if e != nil {
		t.Fatal(e)
	}
	defer v.close()
	m := machine{v: v, env: &simulation{clock: req.Now}}
	if req.Crash != "" {
		s, err := v.load()
		if err != nil {
			t.Fatal(err)
		}
		x := executor{process{s.Base.Dae.Boot, int64(os.Getpid()), 123}, randomID()}
		m.env = &simulation{base: s.Base, clock: req.Now, worker: x}
		m.fault = func(p string) error {
			if p == req.Crash {
				os.Exit(23)
			}
			return nil
		}
		m.recover(s.Job, x)
		t.Fatal("missing crash")
	}
	if req.ReadOnly {
		release, e := m.enter()
		if e != nil {
			t.Fatal(e)
		}
		defer release()
		os.Stdout.Write([]byte("R"))
		var b [1]byte
		os.Stdin.Read(b[:])
		return
	}
	// The parent MUST release upgrade.lock while waiting for the child ACK;
	// the child can therefore acquire the lock itself and acknowledge without
	// deadlocking against the panel.
	lock, e := v.lock()
	if e != nil {
		t.Fatal("parent must release vault lock before waiting for child ACK:", e)
	}
	defer lock.Close()
	if _, e = m.acknowledge(req.Ack); e != nil {
		t.Fatal(e)
	}
}
func spawnFixture(t *testing.T, req childRequest) func() {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestAckProcess$")
	c.Env = append(os.Environ(), "DAEPULSE_FIXTURE_CHILD=1")
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	c.Stderr = os.Stderr
	if e := c.Start(); e != nil {
		t.Fatal(e)
	}
	if e := json.NewEncoder(in).Encode(req); e != nil {
		t.Fatal(e)
	}
	if req.ReadOnly {
		var b [1]byte
		if _, e := out.Read(b[:]); e != nil || b[0] != 'R' {
			t.Fatal("child not ready")
		}
	}
	return func() {
		in.Close()
		if e := c.Wait(); req.Crash != "" {
			if c.ProcessState.ExitCode() != 23 {
				t.Fatal("unexpected child exit", e)
			}
		} else if e != nil {
			t.Fatal(e)
		}
	}
}
func autoSeal(t *testing.T, m *machine) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.supervise(ctx) }()
	if e := <-done; e != denied {
		t.Fatal("watchdog", e)
	}
}

type badWriter struct {
	*httptest.ResponseRecorder
	flush bool
}

func (w badWriter) Write(b []byte) (int, error) {
	if !w.flush {
		return 0, denied
	}
	return w.ResponseRecorder.Write(b)
}
func (w badWriter) FlushError() error { return denied }
