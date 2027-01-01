package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const page = `<!doctype html><html><body><script src="/assets/app.js"></script></body></html>`

type simulation struct {
	clock         time.Time
	base          baseline
	panel         process
	exe           fileID
	p             proof
	worker        executor
	mode          string
	stops, starts int
	delayed       bool
}

func (f *simulation) now() time.Time           { return f.clock }
func (f *simulation) advance(d time.Duration)  { f.clock = f.clock.Add(d) }
func (f *simulation) alive(p process) bool     { return p.valid() && (p == f.panel || p == f.worker.Proc) }
func (f *simulation) upgrader(x executor) bool { return f.worker == x && x.valid() }
func (f *simulation) launch(j, n string) ack {
	x := executor{process{f.base.Dae.Boot, 99, 1}, randomID()}
	if f.mode != "dead" {
		f.worker = x
	}
	return ack{j, n, x}
}
func (f *simulation) stop(p process, d time.Duration) bool {
	f.stops++
	if f.mode == "refuse" || f.mode == "pending" || p != f.panel {
		return false
	}
	f.panel = process{}
	return true
}
func (f *simulation) quiet() bool                        { return !f.panel.valid() }
func (f *simulation) supervisedWithoutPendingStop() bool { return f.mode != "pending" }
func (f *simulation) start(p proof, id fileID) bool {
	if !f.quiet() {
		return f.exe == id
	}
	f.starts++
	f.panel = process{f.base.Dae.Boot, 7, int64(10 + f.starts)}
	f.exe = id
	f.p = p
	return true
}
func (f *simulation) baseline() (baseline, bool) { return f.base, !f.delayed }
func (f *simulation) observe() sample {
	s := sample{f.panel, f.base.Listen, 1, []uint64{1}, f.exe, f.p.SHA, f.base, true, nil}
	mode := f.mode
	if f.p.Version == "0.4.0" && mode != "both" {
		mode = ""
	}
	switch mode {
	case "socket":
		s.Owned = nil
	case "listen":
		s.Listen = "127.0.0.1:1"
	case "ticks":
		f.panel.Ticks++
		s.Panel = f.panel
	case "exe":
		s.Exe.Ino++
	case "dae":
		s.Base.Dae.Ticks++
	}
	s.Get = func(path string) reply {
		switch path {
		case "/api/health":
			v := f.p.Version
			if mode == "version" || mode == "both" {
				v = "wrong"
			}
			return reply{200, "application/json", []byte(`{"version":"` + v + `"}`)}
		case "/":
			if mode == "empty" {
				return reply{200, "text/html", nil}
			}
			return reply{200, "text/html", []byte(page)}
		case "/assets/app.js":
			r := reply{200, "text/javascript", []byte("app")}
			switch mode {
			case "redirect":
				r.Code = 302
			case "hash":
				r.Body = nil
			case "mime":
				r.MIME = "text/html"
			}
			return r
		}
		if mode == "auth" {
			return reply{Code: 200}
		}
		return reply{Code: 401}
	}
	return s
}

func TestMatrix(t *testing.T) {
	data, commit, _, _ := fixture(t)
	next := append(bytes.Clone(data), 1)
	pub, key, _ := ed25519.GenerateKey(nil)
	sign := func(v string, b []byte) proof {
		h := digest(b)
		raw, _ := json.Marshal(manifest{2, repo, "v" + v, v, commit, time.Now().UTC(), map[string]string{"/": digest([]byte(page)), "/assets/app.js": digest([]byte("app"))}, []asset{{"panel", "linux", "amd64", int64(len(b)), h}}, digest(pub)})
		return proof{raw, ed25519.Sign(key, raw), v, h, commit}
	}
	old := sign("0.4.0", data)
	target := sign("0.5.0", next)
	type testCase func(*testing.T, *machine, *simulation, request)
	run := func(name string, fn testCase) {
		t.Run(name, func(t *testing.T) {
			v, e := newVault()
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(v.dir.Name())
			defer v.dir.Close()
			defer v.pin.Close()
			id, e := v.create("panel", data, 0555)
			if e != nil {
				t.Fatal(e)
			}
			f := &simulation{clock: time.Now(), base: baseline{Dae: process{"A", 1, 1}, Listen: "127.0.0.1:8765"}, panel: process{"A", 7, 10}, exe: id, p: old}
			for i := range f.base.Config {
				f.base.Config[i] = digest([]byte{byte(i)})
			}
			m := &machine{dispatch: sendAck(f), recoveryKeys: []ed25519.PublicKey{pub}, v: v, keys: []ed25519.PublicKey{pub}, arch: "amd64", env: f}
			b := binding{"session", "upgrade", target.SHA, old.Version, randomID(), ""}
			r := request{b, m.gate.issue(b, f.now()), origin, true, old, target, next, f.panel, f.base}
			fn(t, m, f, r)
		})
	}
	submit := func(m *machine, r request) int { return m.admit(context.Background(), r, httptest.NewRecorder()) }
	state := func(t *testing.T, m *machine, want phase) record {
		s, e := m.v.load()
		if e != nil || s.Phase != want {
			t.Fatalf("want %s got %s %v", want, s.Phase, e)
		}
		return s
	}
	arm := func(t *testing.T, m *machine, r request) ack {
		w := httptest.NewRecorder()
		if n := m.admit(context.Background(), r, w); n != 202 || !w.Flushed {
			t.Fatalf("admit %d", n)
		}
		s := state(t, m, armed)
		raw, _, _ := m.v.read(stateName, 0600)
		if bytes.Contains(raw, []byte(r.Token)) || strings.Contains(w.Body.String(), r.Token) {
			t.Fatal("token leaked")
		}
		return ack{s.Job, s.Nonce, s.Worker}
	}
	for _, mode := range []string{"disabled", "signature", "bare", "downgrade", "manual-legacy", "commit", "tamper", "origin", "session", "digest", "expired", "space", "link", "lock", "dir"} {
		group := "F1"
		if strings.Contains("origin session digest expired link lock dir", mode) {
			group = "F2"
		}
		if mode == "space" {
			group = "F9"
		}
		run(group+"-"+mode, func(t *testing.T, m *machine, f *simulation, r request) {
			want := 400
			root := m.v.dir.Name() + "/"
			switch mode {
			case "disabled":
				m.keys = nil
				want = 503
			case "signature":
				r.Target.Sig = nil
			case "bare":
				r.Target.Raw = nil
			case "downgrade":
				r.Target = sign("0.4.0", next)
			case "manual-legacy":
				r.Bind.Action = "rollback"
				r.Target = sign("0.3.0", next)
				r.Bind.Target = randomID()
				legacy := record{Job: r.Bind.Target, Old: r.Target, Original: f.exe}
				if m.backup(&legacy, next) == nil || m.startup(r.Target, f.now().Add(time.Minute)) == nil {
					t.Fatal("legacy")
				}
				r.Token = m.gate.issue(r.Bind, f.now())
			case "commit":
				r.Target.Commit = "wrong"
			case "tamper":
				r.Binary = data
			case "origin":
				r.Origin = "http://other"
				want = 403
			case "session":
				r.Bind.Session = "x"
				want = 403
			case "digest":
				r.Bind.Target = "x"
				want = 403
			case "expired":
				f.advance(5 * time.Minute)
				want = 403
			case "space":
				m.space = func() (uint64, uint64) { return 1, 100 }
				want = 507
			case "link":
				if os.Link(root+"panel", root+"alias") != nil {
					t.Fatal("link")
				}
			case "lock":
				os.Rename(root+lockName, root+"old")
				os.WriteFile(root+lockName, nil, 0600)
				want = 409
			case "dir":
				os.Chmod(root, 0777)
				defer os.Chmod(root, 0700)
				want = 409
			}
			if n := submit(m, r); n != want || f.stops != 0 || submit(m, r) != 403 {
				t.Fatalf("status %d want %d", n, want)
			}
			if mode == "space" {
				state(t, m, idle)
			}
		})
	}
	for _, point := range []string{"after:preparing", "after:prepared", "after:armed", "stopped", "after:switching", "swapped", "damaged", "after:verifying", "after:rolling_back", "restored", "after:rollback_verifying", "budget", "delay", "drift", "boot-timeout"} {
		group := "F3"
		switch point {
		case "budget", "stopped", "swapped", "restored":
			group = "F4"
		case "delay", "drift", "boot-timeout":
			group = "F7"
		}
		run(group+"-"+point, func(t *testing.T, m *machine, f *simulation, r request) {
			cut := point
			want := recovered
			switch point {
			case "swapped", "after:verifying":
				want = complete
			case "after:rolling_back", "restored", "after:rollback_verifying":
				f.mode = "version"
				want = rolled
			case "damaged":
				cut = "swapped"
				want = rolled
			case "budget", "delay", "drift", "boot-timeout":
				cut = "stopped"
			}
			killed := false
			m.fault = func(p string) error {
				if p == cut {
					killed = true
					panic("power")
				}
				return nil
			}
			func() {
				defer func() {
					if recover() != "power" {
						t.Fatal("missing crash")
					}
				}()
				a := arm(t, m, r)
				m.execute(a)
			}()
			if !killed {
				t.Fatal("not killed")
			}
			m.fault = nil
			loc := m.v.locate(r.Bind.Job)
			m.v.close()
			reopened, err := reopen(loc)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.close()
			// Drop all parent, gate and admission state. Only the independent
			// historical verifier and supervisor locator survive this restart.
			m = &machine{v: reopened, env: f, arch: "amd64", recoveryKeys: []ed25519.PublicKey{pub}}
			f.panel = process{}
			if point == "damaged" {
				path := m.v.dir.Name() + "/panel"
				os.Chmod(path, 0600)
				os.WriteFile(path, nil, 0600)
				os.Chmod(path, 0555)
			}
			if point == "delay" || point == "boot-timeout" {
				f.base.Dae.Boot = "B"
				f.delayed = true
			}
			if point == "drift" {
				f.base.Dae.Boot = "B"
				f.base.Config[0] = digest(nil)
				want = manual
			}
			prev, _ := m.v.load()
			x := f.launch("", "").Worker
			x.Proc.Ticks++
			f.worker = x
			if point == "budget" {
				for i := 0; i < 3; i++ {
					m.fault = func(p string) error {
						if p == "after:boot_recovering" {
							return denied
						}
						return nil
					}
					if i == 2 {
						after := m.fault
						m.fault = func(p string) error {
							if p == "before:boot_recovering" {
								return denied
							}
							return nil
						}
						m.recover(r.Bind.Job, x)
						if state(t, m, boot).Attempts != 2 {
							t.Fatal("early budget consumption")
						}
						m.fault = after
						x.Proc.Ticks++
						f.worker = x
					}
					m.recover(r.Bind.Job, x)
					s := state(t, m, boot)
					if s.Attempts != i+1 {
						t.Fatal(s.Attempts)
					}
					x.UUID = randomID()
					x.Proc.Ticks++
					f.worker = x
				}
				m.fault = nil
				autoSeal(t, m)
				state(t, m, manual)
				return
			}
			if f.delayed {
				if m.recover(r.Bind.Job, x) != deferred || m.access("GET", old.SHA, "/", true, false) != 423 {
					t.Fatal("handoff")
				}
				if point == "boot-timeout" {
					f.advance(time.Minute)
					want = manual
				}
				f.delayed = false
			}
			m.recover(r.Bind.Job, x)
			s := state(t, m, want)
			if s.Attempts != 1 || m.execute(ack{s.Job, s.Nonce, prev.Worker}) == nil {
				t.Fatal("stale owner")
			}
			starts := f.starts
			m.recover(s.Job, x)
			if f.starts != starts {
				t.Fatal("terminal restart")
			}
		})
	}
	for _, mode := range []string{"dead", "arm", "timeout", "refuse", "pending", "stage"} {
		run("F6-"+mode, func(t *testing.T, m *machine, f *simulation, r request) {
			f.mode = mode
			switch mode {
			case "dead":
				if submit(m, r) != 500 {
					t.Fatal()
				}
				state(t, m, dead)
			case "arm":
				m.fault = func(p string) error {
					if p == "before:armed" {
						return denied
					}
					return nil
				}
				if submit(m, r) != 500 {
					t.Fatal()
				}
				state(t, m, armFailed)
			case "timeout":
				a := arm(t, m, r)
				f.advance(16 * time.Second)
				if !errors.Is(m.execute(a), busy) {
					t.Fatal()
				}
				f.worker = executor{}
				m.observeParent(a.Job)
				state(t, m, timeout)
			case "stage":
				a := arm(t, m, r)
				s := state(t, m, armed)
				path := m.v.dir.Name() + "/" + s.stage()
				os.Rename(path, path+"-saved")
				os.WriteFile(path, next, 0555)
				os.Chmod(path, 0555)
				m.execute(a)
				state(t, m, manual)
				if f.stops != 0 {
					t.Fatal()
				}
				if _, e := os.Stat(path); e != nil {
					t.Fatal("foreign file removed")
				}
			default:
				m.execute(arm(t, m, r))
				if mode == "pending" {
					state(t, m, manual)
				} else {
					state(t, m, refused)
				}
			}
		})
	}
	for _, mode := range []string{"ok", "version", "auth", "socket", "listen", "ticks", "exe", "empty", "hash", "mime", "redirect", "dae", "both"} {
		group := "F8"
		if mode == "ok" {
			group = "F5"
		}
		if mode == "both" {
			group = "F10"
		}
		run(group+"-"+mode, func(t *testing.T, m *machine, f *simulation, r request) {
			a := arm(t, m, r)
			f.mode = mode
			m.fault = func(p string) error {
				if p == "after:verifying" || p == "after:rollback_verifying" {
					sha := target.SHA
					if p == "after:rollback_verifying" {
						sha = old.SHA
					}
					if m.access("GET", sha, "/assets/app.js", true, false) != 200 || m.access("GET", sha, "/api/overview", true, false) != 401 || m.access("GET", "bad", "/", true, false) != 423 || m.access("GET", sha, "/write", true, true) != 423 {
						t.Fatal("restricted")
					}
				}
				return nil
			}
			m.execute(a)
			want := rolled
			if mode == "ok" {
				want = complete
			}
			if mode == "both" || mode == "ticks" || mode == "exe" {
				want = manual
			}
			s := state(t, m, want)
			if _, _, e := m.readBackup(s.Job); e != nil {
				t.Fatal(e)
			}
			if want == manual {
				m.gate.release()
				if _, e := m.enter(); e == nil {
					t.Fatal("unlocked")
				}
			}
			if want == rolled && f.p.SHA != old.SHA {
				t.Fatal("rollback")
			}
		})
	}
	run("F5-concurrent-start", func(t *testing.T, m *machine, f *simulation, r request) {
		a := arm(t, m, r)
		f.panel = process{}
		x := f.launch("", "").Worker
		x.Proc.Ticks++
		f.worker = x
		entered, release := make(chan struct{}), make(chan struct{})
		m.fault = func(p string) error {
			if p == "after:boot_recovering" {
				close(entered)
				<-release
			}
			return nil
		}
		result := make(chan error, 1)
		go func() { result <- m.recover(a.Job, x) }()
		<-entered
		deadline := f.now().Add(65 * time.Second)
		if !errors.Is(m.startup(old, deadline), busy) || m.access("GET", old.SHA, "/", true, false) != 423 {
			t.Fatal("boot barrier")
		}
		close(release)
		if <-result != nil || m.startup(old, deadline) != nil || m.startup(old, deadline) != nil || f.starts != 1 {
			t.Fatal("duplicate start")
		}
	})
	run("F2-symlink", func(t *testing.T, m *machine, f *simulation, r request) {
		path := m.v.dir.Name()
		if os.Rename(path, path+"-real") != nil {
			t.Fatal()
		}
		defer os.Rename(path+"-real", path)
		if os.Symlink(path+"-real", path) != nil {
			t.Fatal()
		}
		defer os.Remove(path)
		if submit(m, r) != 409 || f.stops != 0 {
			t.Fatal()
		}
	})
	run("F9-repeat", func(t *testing.T, m *machine, f *simulation, r request) {
		f.mode = "hash"
		for range 3 {
			r.Parent = f.panel
			r.Bind.Job = randomID()
			r.Token = m.gate.issue(r.Bind, f.now())
			if e := m.execute(arm(t, m, r)); e != nil {
				t.Fatal(e)
			}
			s := state(t, m, rolled)
			if _, _, e := m.v.read(s.stage(), 0555); !os.IsNotExist(e) {
				t.Fatal("stage")
			}
			if p, _, e := m.readBackup(s.Job); e != nil || p.SHA != old.SHA {
				t.Fatal("backup")
			}
		}
	})
	run("F10-manual-roundtrip", func(t *testing.T, m *machine, f *simulation, r request) {
		if e := m.execute(arm(t, m, r)); e != nil {
			t.Fatal(e)
		}
		b := binding{"session", "rollback", r.Bind.Job, target.Version, randomID(), old.SHA}
		back := request{b, m.gate.issue(b, f.now()), origin, true, target, proof{}, nil, f.panel, f.base}
		if e := m.execute(arm(t, m, back)); e != nil {
			t.Fatal(e)
		}
		if f.p.SHA != old.SHA {

			t.Fatal("wrong version")
		}
		for _, id := range []string{r.Bind.Job, b.Job} {
			if _, _, e := m.readBackup(id); e != nil {
				t.Fatal(e)
			}
		}
	})
	for _, mode := range []string{"held", "finalExit", "child", "missing", "late", "write", "flush", "deadline", "cleanup", "backup", "foreign", "replace", "driftSame", "badBoot", "renew", "sync", "lockMissing", "stateMissing", "stateCopy", "lockCopy", "startup"} {
		run("Revision-"+mode, func(t *testing.T, m *machine, f *simulation, r request) {
			v := m.v
			root := v.dir.Name() + "/"
			switch mode {
			case "startup":
				m.keys = nil
				if submit(m, r) != 503 || m.startup(old, f.now().Add(time.Minute)) != nil {
					t.Fatal("startup")
				}
				return
			case "child":
				wait := spawnFixture(t, childRequest{Loc: v.locate(""), ReadOnly: true})
				status := submit(m, r)
				wait()
				if status != 409 {
					t.Fatal(status)
				}
				r.Token = m.gate.issue(r.Bind, f.now())
				m.dispatch = func(loc locator, a ack) error {
					spawnFixture(t, childRequest{Loc: loc, Ack: a, Now: f.now()})()
					return nil
				}
			case "late", "missing":
				m.dispatch = func(loc locator, a ack) error {
					if mode == "late" {
						f.advance(16 * time.Second)
						return sendAck(f)(loc, a)
					}
					return nil
				}
				if submit(m, r) != 500 || f.stops != 0 {
					t.Fatal(mode)
				}
				state(t, m, dead)
				return
			case "write", "flush":
				if m.admit(context.Background(), r, badWriter{httptest.NewRecorder(), mode == "flush"}) != 502 {
					t.Fatal("lost response")
				}
				s := state(t, m, armed)
				a := ack{s.Job, s.Nonce, s.Worker}
				if m.observeParent(s.Job) != busy || m.execute(a) != nil || m.execute(a) == nil || f.stops != 1 {
					t.Fatal("duplicate owner")
				}
				state(t, m, complete)
				return
			}
			a := arm(t, m, r)
			s := state(t, m, armed)
			if m.access("POST", old.SHA, "/api/health", true, false) != 423 || m.access("GET", old.SHA, "/api/health", true, false) != 200 {
				t.Fatal("armed access")
			}
			switch mode {
			case "lockMissing", "stateMissing", "stateCopy", "lockCopy":
				loc := v.locate(s.Job)
				v.close()
				name := stateName
				if strings.HasPrefix(mode, "lock") {
					name = lockName
				}
				path := root + name
				raw, _ := os.ReadFile(path)
				if os.Rename(path, path+"-held") != nil {
					t.Fatal()
				}
				if strings.HasSuffix(mode, "Copy") {
					if os.WriteFile(path, raw, 0600) != nil {
						t.Fatal()
					}
				}
				if _, e := reopen(loc); e == nil {
					t.Fatal("reset")
				}
				return
			case "sync":
				v.syncFault = func(phase) error { return denied }
				s.Phase = complete
				if v.save(s) == nil {
					t.Fatal()
				}
				raw, _, _ := v.read(stateName, 0600)
				if !bytes.Contains(raw, []byte("completed")) {
					t.Fatal()
				}
				m.gate.release()
				if _, e := m.enter(); e == nil || m.access("GET", old.SHA, "/", true, false) != 423 {
					t.Fatal("undurable open")
				}
				if _, e := reopen(v.locate(s.Job)); e == nil {
					t.Fatal()
				}
				return
			case "held":
				l, e := v.lock()
				if e != nil {
					t.Fatal(e)
				}
				defer l.Close()
				f.advance(time.Minute)
				autoSeal(t, m)
			case "finalExit":
				f.panel = process{}
				f.worker = executor{}
				for range 2 {
					spawnFixture(t, childRequest{Loc: v.locate(s.Job), Now: f.now(), Crash: "after:boot_recovering"})()
				}
				spawnFixture(t, childRequest{Loc: v.locate(s.Job), Now: f.now(), Crash: "before:boot_recovering"})()
				if state(t, m, boot).Attempts != 2 {
					t.Fatal("early charge")
				}
				observer, err := reopen(v.locate(s.Job))
				if err != nil {
					t.Fatal(err)
				}
				defer observer.close()
				monitor := machine{v: observer, env: f}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- monitor.supervise(ctx) }()
				spawnFixture(t, childRequest{Loc: v.locate(s.Job), Now: f.now(), Crash: "after:boot_recovering"})()
				if <-done != denied || state(t, m, manual).Attempts != 3 {
					t.Fatal("automatic seal")
				}
			case "deadline":
				f.advance(time.Minute)
				autoSeal(t, m)
			case "cleanup":
				n := 0
				m.fault = func(p string) error {
					if p == "cleanup" {
						n++
						return denied
					}
					return nil
				}
				f.worker = executor{}
				m.observeParent(s.Job)
				if n != 3 {
					t.Fatal(n)
				}
			case "foreign":
				f.panel.Ticks++
				m.execute(a)
			case "backup":
				for _, name := range []string{s.backup(), s.backup() + ".json"} {
					if os.Rename(root+name, root+name+"-held") != nil {
						t.Fatal()
					}
				}
				copy := s
				if m.backup(&copy, data) != nil {
					t.Fatal()
				}
				m.execute(a)
				if f.stops != 0 {
					t.Fatal()
				}
				if _, e := os.Stat(root + s.backup() + "-held"); e != nil {
					t.Fatal()
				}
				state(t, m, recovered)
				return
			case "replace":
				f.mode = "version"
				m.fault = func(p string) error {
					if p == "after:rolling_back" {
						if os.Rename(root+"panel", root+"saved") != nil {
							t.Fatal()
						}
						if _, e := v.create("panel", []byte("foreign"), 0555); e != nil {
							t.Fatal()
						}
					}
					return nil
				}
				m.execute(a)
				b, _, _ := v.read("panel", 0555)
				if string(b) != "foreign" || f.stops != 1 {
					t.Fatal("touched foreign file")
				}
			case "badBoot", "driftSame", "renew":
				f.panel = process{}
				x := f.launch("", "").Worker
				x.Proc.Ticks++
				f.worker = x
				if mode == "badBoot" {
					f.base.Dae.Boot = "B"
					if m.recover(s.Job, x) == nil {
						t.Fatal()
					}
					state(t, m, armed)
					return
				}
				if mode == "driftSame" {
					f.base.Dae.Ticks++
					m.recover(s.Job, x)
					state(t, m, rolled)
					return
				}
				f.delayed = true
				for range 2 {
					f.advance(20 * time.Second)
					x.Proc.Ticks++
					x.UUID = randomID()
					f.worker = x
					if m.recover(s.Job, x) != deferred || !state(t, m, boot).BootUntil.Equal(s.BootUntil) {
						t.Fatal("renewal")
					}
				}
				f.advance(20 * time.Second)
				autoSeal(t, m)
			default:
				if e := m.execute(a); e != nil {
					t.Fatal(e)
				}
				state(t, m, complete)
				return
			}
			state(t, m, manual)
			if mode == "foreign" && f.stops != 0 {
				t.Fatal("unknown process stopped")
			}
		})
	}
	for _, mode := range []string{"syncOnce", "syncAlways", "syncDuringFinish", "singleFinish", "blockedRename", "writerFirst", "inTime", "strangerPID", "strangerTicks", "strangerBoot", "restoreSwap", "restoreDamage", "backupPair"} {
		run("Final-"+mode, func(t *testing.T, m *machine, f *simulation, r request) {
			a := arm(t, m, r)
			s := state(t, m, armed)
			v := m.v
			root := v.dir.Name() + "/"
			switch mode {
			case "syncOnce", "syncAlways":
				s.Phase = recovered
				loc := v.locate(s.Job)
				calls := 0
				v.witnessFault = func(phase) error {
					calls++
					if mode == "syncAlways" || calls == 1 {
						return denied
					}
					return nil
				}
				m.gate.release()
				tries := 1
				if mode == "syncAlways" {
					tries = 3
				}
				for range tries {
					if v.save(s) == nil {
						t.Fatal("sync error lost")
					}
					b, id, _ := v.read(stateName, 0600)
					mark, _, _ := v.read(lockName, 0600)
					if !bytes.Equal(mark, witness(id, b)) {
						t.Fatal("witness not visible")
					}
					if m.access("GET", old.SHA, "/", true, false) != 423 {
						t.Fatal("access")
					}
					if release, e := m.enter(); e == nil {
						release()
						t.Fatal("enter")
					}
					if m.startup(old, f.now().Add(time.Minute)) == nil {
						t.Fatal("startup")
					}
				}
				if mode == "syncOnce" {
					// Neither reads nor retries without a full durable write acknowledge
					// the failed state. A fresh successful commit is required.
					if _, e := reopen(loc); e == nil {
						t.Fatal("reopened pending")
					}
				}
				v.close()
				if other, e := reopen(loc); e == nil {
					other.close()
					t.Fatal("accepted after FD close")
				}
			case "syncDuringFinish", "singleFinish":
				failed := false
				v.witnessFault = func(p phase) error {
					if p == complete && (!failed || mode != "singleFinish") {
						failed = true
						return denied
					}
					return nil
				}
				if m.execute(a) == nil {
					t.Fatal("accepted failed terminal")
				}
				state(t, m, manual)
			case "writerFirst", "inTime":
				arrived, release := make(chan struct{}), make(chan struct{})
				v.witnessFault = func(p phase) error {
					if p == complete {
						close(arrived)
						<-release
					}
					return nil
				}
				result := make(chan error, 1)
				go func() { result <- m.execute(a) }()
				select {
				case <-arrived:
				case <-time.After(5 * time.Second):
					t.Fatal("writer did not reach final sync")
				}
				if mode == "writerFirst" {
					f.advance(s.BootUntil.Sub(f.now()) + time.Second)
				}
				close(release)
				err := <-result
				if mode == "inTime" {
					if err != nil {
						t.Fatal(err)
					}
					state(t, m, complete)
					if m.access("GET", target.SHA, "/", true, false) != 0 || m.startup(target, f.now().Add(time.Minute)) != nil {
						t.Fatal("timely publication blocked")
					}
					leave, e := m.enter()
					if e != nil {
						t.Fatal(e)
					}
					leave()
					return
				}
				if err == nil {
					t.Fatal("expired writer published")
				}
				loc := v.locate(s.Job)
				check := func() {
					state(t, m, manual)
					m.gate.release()
					if m.access("GET", target.SHA, "/", true, false) != 423 {
						t.Fatal("access")
					}
					if leave, e := m.enter(); e == nil {
						leave()
						t.Fatal("enter")
					}
					if m.startup(target, f.now().Add(time.Minute)) == nil {
						t.Fatal("startup")
					}
				}
				restart := func() {
					m.v.close()
					fresh, e := reopen(loc)
					if e != nil {
						t.Fatal(e)
					}
					m = &machine{v: fresh, env: f, arch: "amd64", recoveryKeys: []ed25519.PublicKey{pub}}
					check()
				}
				check()
				restart()
				autoSeal(t, m)
				check()
				restart()
				m.v.close()
			case "blockedRename":
				observer, e := reopen(v.locate(s.Job))
				if e != nil {
					t.Fatal(e)
				}
				defer observer.close()
				arrived, release := make(chan struct{}), make(chan struct{})
				v.syncFault = func(p phase) error {
					if p == complete {
						close(arrived)
						<-release
					}
					return nil
				}
				result := make(chan error, 1)
				go func() { result <- m.execute(a) }()
				select {
				case <-arrived:
				case <-time.After(5 * time.Second):
					t.Fatal("writer did not reach rename")
				}
				if _, e := observer.load(); e == nil {
					t.Fatal("expected inconsistent snapshot")
				}
				f.advance(time.Minute)
				autoSeal(t, &machine{v: observer, env: f})
				if !observer.sealed(s) {
					t.Fatal("missing independent veto")
				}
				close(release)
				if <-result == nil {
					t.Fatal("writer reopened")
				}
				state(t, m, manual)
				m.gate.release()
				if _, e := m.enter(); e == nil || m.access("GET", target.SHA, "/", true, false) != 423 {
					t.Fatal("veto bypassed")
				}
			case "strangerPID", "strangerTicks", "strangerBoot":
				changed := false
				m.fault = func(p string) error {
					if p == "started" && !changed {
						changed = true
						switch mode {
						case "strangerPID":
							f.panel.PID++
						case "strangerTicks":
							f.panel.Ticks++
						case "strangerBoot":
							f.panel.Boot = "foreign"
						}
					}
					return nil
				}
				m.execute(a)
				final := state(t, m, manual)
				if !changed || f.stops != 1 || f.panel == final.Started || !f.panel.valid() {
					t.Fatal("stranger stopped or accepted")
				}
			case "restoreSwap", "restoreDamage":
				f.mode = "version"
				injected := false
				m.fault = func(p string) error {
					if name, ok := strings.CutPrefix(p, "restore-created:"); ok {
						injected = true
						if mode == "restoreSwap" {
							if os.Rename(root+name, root+name+"-orig") != nil {
								t.Fatal()
							}
							if _, e := v.create(name, data, 0555); e != nil {
								t.Fatal(e)
							}
						} else {
							if os.Chmod(root+name, 0600) != nil || os.WriteFile(root+name, []byte("corrupted"), 0600) != nil || os.Chmod(root+name, 0555) != nil {
								t.Fatal()
							}
						}
					}
					return nil
				}
				m.execute(a)
				state(t, m, manual)
				b, id, e := v.read("panel", 0555)
				if e != nil || !injected || id != s.Stage || !bytes.Equal(b, next) {
					t.Fatal("target overwritten")
				}
				if _, b, e = m.boundBackup(s); e != nil || !bytes.Equal(b, data) {
					t.Fatal("backup lost")
				}
			case "backupPair":
				if m.execute(a) != nil {
					t.Fatal("upgrade")
				}
				b := binding{"session", "rollback", s.Job, target.Version, randomID(), old.SHA}
				back := request{b, m.gate.issue(b, f.now()), origin, true, target, proof{}, nil, f.panel, f.base}
				for _, name := range []string{s.backup(), s.backup() + ".json"} {
					if os.Rename(root+name, root+name+"-original") != nil {
						t.Fatal()
					}
				}
				other := append(bytes.Clone(data), 2)
				s.Old = sign("0.4.1", other)
				if e := m.backup(&s, other); e != nil {
					t.Fatal(e)
				}
				if p, _, e := m.readBackup(s.Job); e != nil || p.Version != "0.4.1" {
					t.Fatal("not a valid signed replacement")
				}
				if submit(m, back) != 400 || f.stops != 1 || f.p.SHA != target.SHA {
					t.Fatal("substituted rollback")
				}
				state(t, m, complete)
			}
		})
	}
	run("F11-drain", func(t *testing.T, m *machine, f *simulation, r request) {
		done, e := m.enter()
		if e != nil {
			t.Fatal(e)
		}
		result := make(chan int, 1)
		go func() { result <- submit(m, r) }()
		for {
			m.gate.mu.Lock()
			closed := m.gate.closed
			m.gate.mu.Unlock()
			if closed {
				break
			}
			time.Sleep(time.Millisecond)
		}
		r.Token = m.gate.issue(r.Bind, f.now())
		if submit(m, r) != 409 {
			t.Fatal("concurrent")
		}
		done()
		if <-result != 202 {
			t.Fatal("drain")
		}
		m.gate.release()
		for range 4 {
			if _, e = m.enter(); !errors.Is(e, busy) {
				t.Fatal(e)
			}
		}
		os.WriteFile(m.v.dir.Name()+"/"+stateName, []byte("{"), 0600)
		if _, e = m.enter(); e == nil {
			t.Fatal("corruption")
		}
	})
}

func TestSignedWebBoundary(t *testing.T) {
	for _, html := range []string{
		"<!doctype html><html><body></body></html>",
		strings.Replace(page, "/assets/", "//example.invalid/", 1),
		strings.Replace(page, "/assets/", "/assets/../", 1),
		strings.Replace(page, "app.js", "app.js?x", 1),
		page,
	} {
		web := map[string]string{"/": digest([]byte(html)), "/assets/app.js": digest([]byte("app"))}
		if html == page {
			web["/assets/extra.js"] = digest(nil)
		}
		if webOK(web, func(path string) reply {
			if path == "/" {
				return reply{200, "text/html", []byte(html)}
			}
			if path != "/assets/app.js" {
				return reply{Code: 404}
			}
			return reply{200, "text/javascript", []byte("app")}
		}) {
			t.Fatal("accepted incomplete or unsafe signed page")
		}
	}
}

func (f *simulation) instance() process { return f.panel }
func sendAck(f *simulation) func(locator, ack) error {
	return func(loc locator, a ack) error {
		v, e := reopen(loc)
		if e != nil {
			return e
		}
		defer v.close()
		child := machine{v: v, env: f}
		_, e = child.acknowledge(a)
		return e
	}
}
