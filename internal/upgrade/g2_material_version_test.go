//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	g2ELFOnce   sync.Once
	g2ELFData   map[string][]byte
	g2ELFCommit string
	g2ELFErr    error
)

func g2BuiltELFs() (map[string][]byte, string, error) {
	g2ELFOnce.Do(func() {
		dir, err := os.MkdirTemp("", "g2-elf-fixture-")
		if err != nil {
			g2ELFErr = err
			return
		}
		defer os.RemoveAll(dir)
		run := func(args ...string) (string, error) {
			c := exec.Command(args[0], args[1:]...)
			c.Dir = dir
			c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local", "GOSUMDB=off", "GOTELEMETRY=off", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
			out, e := c.CombinedOutput()
			return strings.TrimSpace(string(out)), e
		}
		for _, step := range [][]string{
			{"git", "init", "-q"},
			{"go", "mod", "init", "github.com/" + repo},
		} {
			if _, err := run(step...); err != nil {
				g2ELFErr = err
				return
			}
		}
		if err := os.MkdirAll(filepath.Join(dir, "cmd", "daepulse"), 0700); err != nil {
			g2ELFErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "cmd", "daepulse", "main.go"), []byte("package main\nfunc main(){}\n"), 0600); err != nil {
			g2ELFErr = err
			return
		}
		if _, err := run("git", "add", "."); err != nil {
			g2ELFErr = err
			return
		}
		if _, err := run("git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"); err != nil {
			g2ELFErr = err
			return
		}
		commit, err := run("git", "rev-parse", "HEAD")
		if err != nil {
			g2ELFErr = err
			return
		}
		out := map[string][]byte{}
		for _, arch := range []string{"amd64", "arm64"} {
			c := exec.Command("go", "build", "-buildvcs=true", "-o", filepath.Join(dir, "app-"+arch), "./cmd/daepulse")
			c.Dir = dir
			c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local", "GOSUMDB=off", "GOTELEMETRY=off", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
			if b, e := c.CombinedOutput(); e != nil {
				g2ELFErr = errors.New(e.Error() + ": " + string(b))
				return
			}
			b, e := os.ReadFile(filepath.Join(dir, "app-"+arch))
			if e != nil {
				g2ELFErr = e
				return
			}
			out[arch] = b
		}
		g2ELFData, g2ELFCommit = out, commit
	})
	return g2ELFData, g2ELFCommit, g2ELFErr
}

func g2PanelVariant(base []byte, tag byte) []byte {
	b := bytes.Clone(base)
	if tag != 0 {
		b = append(b, tag)
	}
	return b
}

// g2BuildReleaseFixture mirrors buildRelease13Fixture but authenticates real
// static ELF panel payloads so proof.check/recheck inspect/verify them.
func g2BuildReleaseFixture(t *testing.T, prodPub ed25519.PublicKey, prodPriv ed25519.PrivateKey, recPub ed25519.PublicKey, recPriv ed25519.PrivateKey, version, commit, salt string, amd64, arm64 []byte) *release13Fixture {
	t.Helper()
	tag := "v" + version
	web := map[string]string{
		"/":            digest([]byte("page-" + salt)),
		"/assets/a.js": digest([]byte("app-" + salt)),
	}
	m := manifest{
		Schema:    2,
		Repo:      repo,
		Tag:       tag,
		Version:   version,
		Commit:    commit,
		Published: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Web:       web,
		Assets: []asset{
			{Name: "daepulse-linux-amd64", OS: "linux", Arch: "amd64", Size: int64(len(amd64)), SHA: digest(amd64)},
			{Name: "daepulse-linux-arm64", OS: "linux", Arch: "arm64", Size: int64(len(arm64)), SHA: digest(arm64)},
		},
		KeyID: digest(prodPub),
	}
	rawM, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sigM := ed25519.Sign(prodPriv, rawM)
	arm := m.Assets[1]
	rawA, err := BuildRecoveryAuthRaw(digest(recPub), m.Version, m.Commit, digest(rawM), arm.Name, arm.SHA, arm.Size, m.Web)
	if err != nil {
		t.Fatal(err)
	}
	sigA, err := SignRecoveryRaw(recPriv, rawA)
	if err != nil {
		t.Fatal(err)
	}
	build8 := map[string][]byte{
		"daepulse-linux-amd64":               amd64,
		"daepulse-linux-arm64":               arm64,
		ReleaseManifestName:                  rawM,
		ReleaseSHA256SUMSName:                legacyChecksums13(amd64, arm64, rawM),
		"daepulse-upgrader-linux-arm64":      []byte("upgrader-" + salt),
		"daepulse-upgrader.init":             []byte("init-" + salt),
		"daepulse-first-install-linux-arm64": []byte("first-install-" + salt),
		"mt6000-first-install":               []byte("script-" + salt),
	}
	receipt, err := BuildReleaseReceipt(build8, tag, commit)
	if err != nil {
		t.Fatal(err)
	}
	payloads := map[string][]byte{
		"daepulse-linux-arm64":               arm64,
		"daepulse-upgrader-linux-arm64":      build8["daepulse-upgrader-linux-arm64"],
		"daepulse-upgrader.init":             build8["daepulse-upgrader.init"],
		"daepulse-first-install-linux-arm64": build8["daepulse-first-install-linux-arm64"],
		"mt6000-first-install":               build8["mt6000-first-install"],
	}
	f, rawF, err := BuildAndCheckFirstInstallManifest(m, rawM, rawA, digest(prodPub), digest(receipt), payloads)
	if err != nil {
		t.Fatal(err)
	}
	sigF, err := SignFirstInstallRaw(prodPriv, rawF)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"daepulse-linux-amd64":               amd64,
		"daepulse-linux-arm64":               arm64,
		ReleaseManifestName:                  rawM,
		ReleaseSHA256SUMSName:                build8[ReleaseSHA256SUMSName],
		"daepulse-upgrader-linux-arm64":      build8["daepulse-upgrader-linux-arm64"],
		"daepulse-upgrader.init":             build8["daepulse-upgrader.init"],
		"daepulse-first-install-linux-arm64": build8["daepulse-first-install-linux-arm64"],
		"mt6000-first-install":               build8["mt6000-first-install"],
		ReleaseManifestSignatureName:         sigM,
		FirstInstallManifestName:             rawF,
		FirstInstallSignatureName:            sigF,
		RecoveryAuthName:                     rawA,
		RecoveryAuthSignatureName:            sigA,
	}
	return &release13Fixture{
		prodPub: prodPub, prodPriv: prodPriv, recPub: recPub, recPriv: recPriv,
		tag: tag, version: version, commit: commit,
		m: m, a: mustParseA(t, rawA), f: f,
		rawM: rawM, sigM: sigM, rawA: rawA, sigA: sigA, rawF: rawF, sigF: sigF, receipt: receipt, files: files,
	}
}

func g2VersionMats(t *testing.T, fx *release13Fixture) ProductionReleaseMaterials {
	t.Helper()
	files := cloneFiles(fx.files)
	files[FirstInstallReceiptName] = bytes.Clone(fx.receipt)
	v13, err := VerifyRelease13WithKeys([]ed25519.PublicKey{fx.prodPub}, []ed25519.PublicKey{fx.recPub}, cloneFiles(fx.files), fx.tag, fx.commit)
	if err != nil {
		t.Fatalf("fixture release v13 verify: %v", err)
	}
	panelName := "daepulse-linux-" + runtime.GOARCH
	panel := fx.files[panelName]
	if len(panel) == 0 {
		t.Fatalf("fixture missing panel for arch %s", runtime.GOARCH)
	}
	return ProductionReleaseMaterials{
		Version:       fx.version,
		Tag:           fx.tag,
		Commit:        fx.commit,
		ManifestSHA:   digest(fx.rawM),
		RecoverySHA:   digest(fx.rawA),
		PanelSHA:      digest(panel),
		PanelBytes:    bytes.Clone(panel),
		UpgraderBytes: bytes.Clone(fx.files["daepulse-upgrader-linux-arm64"]),
		InitBytes:     bytes.Clone(fx.files["daepulse-upgrader.init"]),
		Files:         files,
		Verified:      v13,
		PanelProof: proof{
			Raw: bytes.Clone(fx.rawM), Sig: bytes.Clone(fx.sigM),
			Version: fx.version, SHA: digest(panel), Commit: fx.commit,
		},
	}
}

func writeReleaseMaterialDir(t *testing.T, dir string, fx *release13Fixture) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	files := cloneFiles(fx.files)
	files[FirstInstallReceiptName] = bytes.Clone(fx.receipt)
	for _, n := range productionMaterialFileNames() {
		if files[n] == nil {
			t.Fatalf("fixture missing production material %s", n)
		}
		if err := os.WriteFile(filepath.Join(dir, n), files[n], 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVersionMaterialPersistencePerVersionAndRollbackSelection(t *testing.T) {
	elfs, commit, err := g2BuiltELFs()
	if err != nil {
		t.Fatal(err)
	}
	prodPub, prodPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(prodPriv) })
	type verFixture struct {
		fx   *release13Fixture
		recP ed25519.PublicKey
		mats ProductionReleaseMaterials
	}
	mk := func(version, salt string, tag byte) verFixture {
		recPub, recPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(recPriv) })
		a64 := g2PanelVariant(elfs["amd64"], tag)
		r64 := g2PanelVariant(elfs["arm64"], tag)
		fx := g2BuildReleaseFixture(t, prodPub, prodPriv, recPub, recPriv, version, commit, salt, a64, r64)
		return verFixture{fx: fx, recP: recPub, mats: g2VersionMats(t, fx)}
	}
	v040 := mk("0.4.0", "gen1", 1)
	v041 := mk("0.4.1", "gen2", 2)
	v042 := mk("0.4.2", "gen3", 3)
	v030 := mk("0.3.0", "below", 4)

	pkeys := []ed25519.PublicKey{prodPub}
	recPubs := []ed25519.PublicKey{v040.recP, v041.recP, v042.recP, v030.recP}

	oldP, oldR := prodReleaseKeys, prodRecoveryAnchorKeys
	prodReleaseKeys = func() []ed25519.PublicKey { return pkeys }
	prodRecoveryAnchorKeys = func() []ed25519.PublicKey { return recPubs }
	defer func() { prodReleaseKeys, prodRecoveryAnchorKeys = oldP, oldR }()

	vaultDir := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(vaultDir), 0700)
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()

	// Consecutive verified versions 0.4.0 -> 0.4.1 -> 0.4.2 are persisted with
	// their own original artifacts and M/S/A/A.sig.
	for _, vf := range []verFixture{v040, v041, v042} {
		if err := persistVersionMaterialsWithKeys(v, vf.mats, vf.fx.rawA, vf.fx.sigA, pkeys, recPubs); err != nil {
			t.Fatalf("persist version %s: %v", vf.fx.version, err)
		}
		prefix := versionMaterialPrefix(vf.fx.version)
		for _, suffix := range []string{ReleaseManifestName, ReleaseManifestSignatureName, RecoveryAuthName, RecoveryAuthSignatureName, "panel", "upgrader", "init", versionMaterialMetaName} {
			if _, _, err := v.read(prefix+suffix, materialPerm); err != nil {
				t.Fatalf("version %s persisted file %s missing/invalid: %v", vf.fx.version, suffix, err)
			}
		}
	}

	// A below-0.4.0 version must be rejected at both persistence and load.
	if atOrAboveFloor("0.3.0") {
		t.Fatal("0.3.0 must be below signed 0.4.0 floor")
	}
	if err := persistVersionMaterialsWithKeys(v, v030.mats, v030.fx.rawA, v030.fx.sigA, pkeys, recPubs); err == nil {
		t.Fatal("below-floor version material persistence must be rejected")
	}
	if _, _, _, err := loadPersistedVersionMaterialsWithKeys(v, "0.3.0", pkeys, recPubs); err == nil {
		t.Fatal("below-floor version material load must be rejected")
	}

	// Each version loads its own M/S/A/A.sig + original artifact bytes.
	for _, vf := range []verFixture{v040, v041, v042} {
		mats, rawA, rawASig, err := loadPersistedVersionMaterialsWithKeys(v, vf.fx.version, pkeys, recPubs)
		if err != nil {
			t.Fatalf("load %s: %v", vf.fx.version, err)
		}
		if !bytes.Equal(rawA, vf.fx.rawA) || !bytes.Equal(rawASig, vf.fx.sigA) {
			t.Fatalf("version %s loaded wrong recovery material", vf.fx.version)
		}
		if !bytes.Equal(mats.PanelBytes, vf.mats.PanelBytes) || !bytes.Equal(mats.UpgraderBytes, vf.mats.UpgraderBytes) || !bytes.Equal(mats.InitBytes, vf.mats.InitBytes) {
			t.Fatalf("version %s loaded wrong original artifacts", vf.fx.version)
		}
		if mats.Version != vf.fx.version || mats.RecoverySHA != digest(vf.fx.rawA) || mats.PanelSHA != vf.mats.PanelSHA {
			t.Fatalf("version %s loaded metadata mismatch: %+v", vf.fx.version, mats)
		}
	}
	if bytes.Equal(v040.fx.rawA, v041.fx.rawA) || bytes.Equal(v041.fx.rawA, v042.fx.rawA) {
		t.Fatal("test fixtures must carry distinct per-version recovery credentials")
	}

	// Offline rollback binding strictly selects the TARGET version's R credential,
	// not the current/newest version or the floor credential.
	c := &ProdMachineController{paths: ProductionPaths{VaultDir: vaultDir}}
	writeBackup := func(job string, vf verFixture) proof {
		id, err := v.create("backup-"+job, vf.mats.PanelBytes, 0555)
		if err != nil {
			t.Fatal(err)
		}
		old := vf.mats.PanelProof
		raw, _ := json.Marshal(metadata{Job: job, Old: old, Original: id, Copy: id})
		if _, err := v.create("backup-"+job+".json", raw, 0600); err != nil {
			t.Fatal(err)
		}
		return old
	}
	for i, vf := range []verFixture{v040, v041, v042, v030} {
		job := strings.Repeat(string(rune('a'+i)), 32)
		writeBackup(job, vf)
		old, backup, mats, rawA, rawASig, rerr := c.readRollbackBinding(job, job)
		if vf.fx.version == "0.3.0" {
			if rerr == nil {
				t.Fatal("rollback binding for below-floor version must be rejected")
			}
			continue
		}
		if rerr != nil {
			t.Fatalf("rollback binding for %s: %v", vf.fx.version, rerr)
		}
		if old.Version != vf.fx.version || !bytes.Equal(rawA, vf.fx.rawA) || !bytes.Equal(rawASig, vf.fx.sigA) {
			t.Fatalf("rollback binding for %s selected wrong R material", vf.fx.version)
		}
		if !bytes.Equal(backup, vf.mats.PanelBytes) || !bytes.Equal(mats.PanelBytes, backup) || mats.RecoverySHA != vf.fx.matsRecoverySHA() {
			t.Fatalf("rollback binding for %s material mismatch", vf.fx.version)
		}
		// Direct version-loader used by loadRollbackVersionMaterial returns this
		// version's credential as well.
		lm, la, las, lerr := c.loadRollbackVersionMaterialWithKeys(v, vf.fx.version, pkeys, recPubs)
		if lerr != nil || !bytes.Equal(la, vf.fx.rawA) || !bytes.Equal(las, vf.fx.sigA) || lm.Version != vf.fx.version {
			t.Fatalf("loadRollbackVersionMaterialWithKeys %s failed: %v", vf.fx.version, lerr)
		}
	}

	// Corrupting a persisted version credential fails verification (never falls
	// back to another version's or the floor's R material).
	badName := versionMaterialPrefix(v041.fx.version) + RecoveryAuthName
	_, bid, err := v.read(badName, materialPerm)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.remove(badName, bid, materialPerm); err != nil {
		t.Fatal(err)
	}
	if _, err := v.create(badName, []byte(`{"tampered":true}`), materialPerm); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadPersistedVersionMaterialsWithKeys(v, v041.fx.version, pkeys, recPubs); err == nil {
		t.Fatal("tampered per-version recovery credential must fail verification")
	}

	// Directory-based material verification also works with dirfd Openat and
	// rejects symlink entries and directory substitution.
	dir := filepath.Join(t.TempDir(), "material")
	writeReleaseMaterialDir(t, dir, v040.fx)
	if m, err := VerifyProductionMaterialDir(dir, "0.4.0"); err != nil || m.Version != "0.4.0" {
		t.Fatalf("valid synthetic material dir rejected: %v", err)
	}
	symDir := filepath.Join(t.TempDir(), "material-sym")
	writeReleaseMaterialDir(t, symDir, v040.fx)
	manifestPath := filepath.Join(symDir, ReleaseManifestName)
	if err := os.Remove(manifestPath); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "manifest-target")
	if err := os.WriteFile(target, v040.fx.rawM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, manifestPath); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyProductionMaterialDir(symDir, "0.4.0"); err == nil {
		t.Fatal("symlink material entry must be rejected")
	}
	// Directory substitution during verification: swap the path after the
	// verified dirfd is opened. The post-read Lstat identity check must reject.
	subDir := filepath.Join(t.TempDir(), "material-sub")
	writeReleaseMaterialDir(t, subDir, v040.fx)
	altDir := filepath.Join(t.TempDir(), "material-alt")
	writeReleaseMaterialDir(t, altDir, v040.fx)
	oldHook := prodMaterialAfterOpen
	prodMaterialAfterOpen = func() {
		prodMaterialAfterOpen = nil
		_ = os.Rename(subDir, subDir+"-old")
		_ = os.Rename(altDir, subDir)
	}
	_, subErr := VerifyProductionMaterialDir(subDir, "0.4.0")
	prodMaterialAfterOpen = oldHook
	if subErr == nil || !errors.Is(subErr, denied) {
		t.Fatalf("directory substitution must be rejected with denied, got %v", subErr)
	}
}

func (fx *release13Fixture) matsRecoverySHA() string { return digest(fx.rawA) }

func TestFindPersistedVersionMaterialsRejectsOrphanResidue(t *testing.T) {
	w := newG2AdmissionWorld(t)
	setup := w.setup(t, "0.4.0")
	setup.prepareVault(t, []g2Version{w.versions["0.4.0"]}, "", nil)
	v, err := makeTestVaultAt(t, setup.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	panel := w.versions["0.4.0"].mats.PanelBytes
	if mats, err := findPersistedVersionMaterialsForPanel(v, panel); err != nil || mats.Version != "0.4.0" {
		t.Fatalf("valid persisted version material scan failed: mats=%+v err=%v", mats, err)
	}
	orphanName := versionMaterialPrefix("0.4.1") + "panel"
	orphanID, err := v.create(orphanName, w.versions["0.4.1"].mats.PanelBytes, materialPerm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := findPersistedVersionMaterialsForPanel(v, panel); err == nil {
		t.Fatal("orphan version material residue without metadata must fail closed")
	}
	if err := v.remove(orphanName, orphanID, materialPerm); err != nil {
		t.Fatal(err)
	}
	if _, err := v.create("version-nothex-panel", panel, materialPerm); err != nil {
		t.Fatal(err)
	}
	if _, err := findPersistedVersionMaterialsForPanel(v, panel); err == nil {
		t.Fatal("malformed version material residue must fail closed")
	}
}
