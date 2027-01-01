// Command daepulse-release-tool operates on reviewed local Git objects and
// untrusted release files. All validation failures terminate the operation.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

const manifest = "release-manifest.json"
const signature = manifest + ".sig"
const sums = "SHA256SUMS"
const limit = 64 << 20

var names = []string{"daepulse-linux-amd64", "daepulse-linux-arm64", manifest, sums}

func check(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func must[T any](v T, e error) T {
	if e != nil {
		panic(e)
	}
	return v
}
func done(e error) {
	if e != nil {
		panic(e)
	}
}
func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func read(r io.Reader, max int64) []byte {
	b := must(io.ReadAll(io.LimitReader(r, max+1)))
	check(int64(len(b)) <= max, "size limit")
	return b
}
func file(p string, max int64) []byte {
	st := must(os.Lstat(p))
	check(st.Mode().IsRegular(), "regular files only")
	f := must(os.Open(p))
	defer f.Close()
	check(os.SameFile(st, must(f.Stat())), "file changed")
	return read(f, max)
}
func write(p string, b []byte) {
	f := must(os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600))
	_, err := f.Write(b)
	done(err)
	done(f.Close())
}
func git(args ...string) string { return string(must(exec.Command("git", args...).Output())) }

var tagRE = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var shaRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

func versions(tag, server, pkg string) {
	check(tagRE.MatchString(tag), "tag")
	match := regexp.MustCompile(`(?m)^const Version = "([^"]+)"$`).FindAllStringSubmatch(server, -1)
	var p struct{ Version string }
	done(json.Unmarshal([]byte(pkg), &p))
	check(len(match) == 1 && "v"+match[0][1] == tag && "v"+p.Version == tag, "source versions")
}
func source(tag, commit string) {
	check(shaRE.MatchString(commit), "commit")
	versions(tag, git("show", commit+":internal/server/server.go"), git("show", commit+":frontend/package.json"))
}

type files map[string][]byte

func (f files) add(name string, b []byte) {
	if name == ".gitkeep" {
		check(len(b) == 0, "placeholder")
		return
	}
	check(name != "", "empty path")
	if name == "index.html" {
		name = ""
	}
	k := "/" + name
	check(f[k] == nil && len(b) > 0, "duplicate or empty web file")
	f[k] = b
}
func (f files) fingerprints() map[string]string {
	out := map[string]string{}
	budget := 16 << 20
	for p, b := range f {
		budget -= len(b)
		check(budget >= 0, "web budget")
		out[p] = hash(b)
	}
	check(upgrade.CheckWebFiles(out, func(p, _ string) []byte { return f[p] }), "web references")
	return out
}
func dist(root string) files {
	f := files{}
	done(filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		done(e)
		if !d.IsDir() {
			f.add(must(filepath.Rel(root, p)), file(p, 4<<20))
		}
		return nil
	}))
	return f
}

// Go 1.24 linux/64 embed.FS points to a slice of 48-byte records.
// Resolve the live variable, slice and string pointers through PT_LOAD.
func embedded(b []byte, arch, commit string) files {
	done(upgrade.InspectRelease(b, arch, commit))
	check(must(buildinfo.Read(bytes.NewReader(b))).GoVersion == "go1.24.13", "toolchain")
	e := must(elf.NewFile(bytes.NewReader(b)))
	defer e.Close()
	at := func(addr, n uint64) []byte {
		for _, p := range e.Progs {
			if p.Type != elf.PT_LOAD || addr < p.Vaddr || n > p.Filesz || addr-p.Vaddr > p.Filesz-n {
				continue
			}
			check(p.Off <= uint64(len(b)) && p.Filesz <= uint64(len(b))-p.Off, "segment")
			i := p.Off + (addr - p.Vaddr)
			return b[i : i+n]
		}
		panic("bad embed address")
	}
	u := binary.LittleEndian.Uint64
	var ptr uint64
	for _, s := range must(e.Symbols()) {
		if s.Name == "github.com/sevenhi/daepulse/internal/web.embedded" {
			check(ptr == 0 && s.Size == 8, "embed symbol")
			ptr = u(at(s.Value, 8))
		}
	}
	check(ptr != 0, "missing embed.FS")
	h := at(ptr, 24)
	n := u(h[8:])
	check(n <= 260 && n == u(h[16:]), "embed count")
	table := at(u(h), 48*n)
	f := files{}
	for len(table) > 0 {
		r := table[:48]
		table = table[48:]
		check(u(r[8:]) <= 256 && u(r[24:]) <= 4<<20, "embed length")
		name := string(at(u(r), u(r[8:])))
		if name == "dist/" || name == "dist/assets/" {
			check(u(r[24:]) == 0, "directory")
			continue
		}
		check(strings.HasPrefix(name, "dist/"), "embed root")
		f.add(name[5:], at(u(r[16:]), u(r[24:])))
	}
	return f
}
func checksums(f files) []byte {
	var s strings.Builder
	for _, name := range names[:3] {
		fmt.Fprintf(&s, "%s  %s\n", hash(f[name]), name)
	}
	return []byte(s.String())
}
func generate(dir, tag, commit, id string) {
	check(strings.TrimSpace(git("rev-parse", "HEAD")) == commit && git("status", "--porcelain") == "", "dirty or wrong source")
	source(tag, commit)
	m := upgrade.Manifest{Schema: 2, Repo: "sevenhi/daepulse", Tag: tag, Version: tag[1:], Commit: commit, Published: time.Now().UTC(), Web: dist("internal/web/dist").fingerprints(), KeyID: id}
	f := files{}
	for _, name := range names[:2] {
		b := file(filepath.Join(dir, name), limit)
		f[name] = b
		m.Assets = append(m.Assets, upgrade.Asset{Name: name, OS: "linux", Arch: strings.TrimPrefix(name, "daepulse-linux-"), Size: int64(len(b)), SHA: hash(b)})
	}
	f[manifest] = must(json.MarshalIndent(m, "", "  "))
	f[sums] = checksums(f)
	validate(f, tag, commit)
	for _, k := range names[2:] {
		write(filepath.Join(dir, k), f[k])
	}
	load(dir, false)
}
func validate(f files, tag, commit string) {
	source(tag, commit)
	validateMaterialFields(f, tag, commit)
}
func validateMaterialFields(f files, tag, commit string) {
	check(shaRE.MatchString(commit), "commit")
	check(tagRE.MatchString(tag), "tag")
	m := must(upgrade.ParseRelease(f[manifest], tag))
	check(m.Commit == commit && bytes.Equal(f[sums], checksums(f)), "identity or checksums")
	for i, a := range m.Assets {
		b := f[a.Name]
		check(a.Name == names[i] && a.Name == "daepulse-linux-"+a.Arch && int64(len(b)) == a.Size && hash(b) == a.SHA, "asset")
		check(maps.Equal(embedded(b, a.Arch, commit).fingerprints(), m.Web), "embedded web mismatch")
	}
}
func allowed(signed bool) map[string]int64 {
	m := map[string]int64{names[0]: limit, names[1]: limit, manifest: 64 << 10, sums: 1024}
	if signed {
		m[signature] = 64
	}
	return m
}
func load(dir string, signed bool) files { return loadWith(dir, allowed(signed)) }
func loadWith(dir string, a map[string]int64) files {
	st := must(os.Lstat(dir))
	check(st.IsDir(), "release directory")
	entries := must(os.ReadDir(dir))
	check(len(entries) == len(a), "file count")
	f := files{}
	for _, d := range entries {
		k := d.Name()
		check(a[k] > 0, "unexpected file")
		f[k] = file(filepath.Join(dir, k), a[k])
	}
	return f
}
func unpack(raw []byte, expected string) files { return unpackWith(raw, expected, allowed(false)) }
func unpackWith(raw []byte, expected string, a map[string]int64) files {
	check(hash(raw) == expected, "archive digest")
	// A bounded central directory prevents allocation of millions of entries
	// before archive/zip can return its file list. Accept single-disk ZIP and ZIP64.
	check(len(raw) >= 22, "truncated zip")
	end := raw[len(raw)-22:]
	u16 := binary.LittleEndian.Uint16
	u32 := binary.LittleEndian.Uint32
	u64 := binary.LittleEndian.Uint64
	check(u32(end) == 0x06054b50 && u32(end[4:]) == 0 && u16(end[20:]) == 0, "zip trailer")
	pos := uint64(len(raw) - 22)
	size, offset := uint64(u32(end[12:])), uint64(u32(end[16:]))
	if u16(end[10:]) == 65535 || size == 0xffffffff || offset == 0xffffffff {
		check(pos >= 76, "zip64 length")
		locator := raw[pos-20 : pos]
		pos -= 76
		trailer := raw[pos : pos+56]
		check(u32(locator) == 0x07064b50 && u32(locator[4:]) == 0 && u64(locator[8:]) == pos && u32(locator[16:]) == 1, "zip64 locator")
		count := uint64(len(a))
		check(u32(trailer) == 0x06064b50 && u64(trailer[4:]) == 44 && u64(trailer[16:]) == 0 && u64(trailer[24:]) == count && u64(trailer[32:]) == count, "zip64 entries")
		size, offset = u64(trailer[40:]), u64(trailer[48:])
	} else {
		count := uint16(len(a))
		check(u16(end[8:]) == count && u16(end[10:]) == count, "zip entries")
	}
	check(size <= 64<<10 && offset <= pos && pos-offset == size, "zip directory")
	z := must(zip.NewReader(bytes.NewReader(raw), int64(len(raw))))
	check(len(z.File) == len(a), "zip count")
	f := files{}
	for _, entry := range z.File {
		k := entry.Name
		max := a[k]
		check(max > 0 && f[k] == nil && entry.Mode().IsRegular() && entry.UncompressedSize64 <= uint64(max), "unsafe zip")
		r := must(entry.Open())
		f[k] = read(r, max)
		done(r.Close())
	}
	return f
}
func readSeed(path string) []byte {
	var seed []byte
	if path == "-" {
		seed = read(os.Stdin, 32)
	} else {
		st := must(os.Lstat(path))
		check(st.Mode() == 0600 && st.Size() == 32, "seed must be 0600 and 32 bytes")
		input := must(os.Open(path))
		defer input.Close()
		actual := must(input.Stat())
		check(os.SameFile(st, actual) && actual.Mode() == 0600, "seed changed")
		seed = read(input, 32)
	}
	return seed
}
func signWithSeed(f files, tag, commit string, seed []byte, pub ed25519.PublicKey) []byte {
	validate(f, tag, commit)
	m := must(upgrade.ParseRelease(f[manifest], tag))
	check(hash(pub) == m.KeyID && len(pub) == 32, "independent key")
	// The cold checkout and its build inputs are reviewed independently of the bundle.
	check(strings.TrimSpace(git("rev-parse", "HEAD")) == commit && git("status", "--porcelain") == "", "cold checkout")
	check(maps.Equal(dist("internal/web/dist").fingerprints(), m.Web), "cold web build")
	check(len(seed) == 32, "seed length")
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	sig := ed25519.Sign(key, f[manifest])
	check(ed25519.Verify(pub, f[manifest], sig), "self verification")
	return sig
}
func sign(f files, tag, commit, path string, pub ed25519.PublicKey) []byte {
	seed := readSeed(path)
	defer clear(seed)
	return signWithSeed(f, tag, commit, seed, pub)
}
func verify(f files, tag, commit string) {
	done(upgrade.VerifyRelease(f[manifest], f[signature], tag))
	validate(f, tag, commit)
}
func main() {
	defer func() {
		if e := recover(); e != nil {
			fmt.Fprintln(os.Stderr, "release rejected", e)
			os.Exit(1)
		}
	}()
	dispatch(os.Args[1:])
}

func dispatch(a []string) {
	check(len(a) >= 1, "command")
	switch a[0] {
	case "prepare", "finalize":
		// Legacy 4/5-file Draft write and PATCH entry points are closed.
		// Only read-only historical verification and offline helpers stay.
		panic("legacy release write disabled")
	case "assert-and-manifest":
		check(len(a) >= 5, "unexpected arguments")
		generate(a[1], a[2], a[3], a[4])
	case "verify-artifact-bundle":
		check(len(a) >= 6, "unexpected arguments")
		f := unpack(file(a[4], 140<<20), a[5])
		validate(f, a[2], a[3])
		done(os.Mkdir(a[1], 0700))
		for k, b := range f {
			write(filepath.Join(a[1], k), b)
		}
	case "inventory":
		check(len(a) >= 7, "unexpected arguments")
		var r release
		done(json.Unmarshal(file(a[4], 1<<20), &r))
		unique([]release{r}, a[2], a[3], number(a[5]))
		m := inventory(r, false)
		f := load(a[1], false)
		validate(f, a[2], a[3])
		for k, x := range m {
			check(x.Digest == "sha256:"+hash(f[k]) && x.Size == int64(len(f[k])), "draft asset mismatch")
		}
		check(prepareReceipt(a[2], a[3], r.ID, hash(f[manifest]), inventoryHash(m)) == a[6], "prepare receipt")
		fmt.Println("prepare receipt confirmed")
	case "sign-offline":
		// Legacy 4/5-file offline signature write entry point is closed.
		// Only read-only historical verification and the 13-asset offline helpers remain.
		panic("legacy sign-offline disabled")
	case "verify-release":
		check(len(a) == 4, "unexpected arguments")
		verify(load(a[1], true), a[2], a[3])
	case "prepare-13":
		check(len(a) == 5, "unexpected arguments")
		env := os.Getenv
		event("prepare", env("GITHUB_EVENT_NAME"), env("GITHUB_REF"), env("GITHUB_REPOSITORY"), a[2], env("GITHUB_RUN_ATTEMPT"))
		guard(a[2], a[3])
		prepare13(a[1], a[4], a[2], a[3], validateBuild13)
	case "finalize-13":
		check(len(a) == 4, "unexpected arguments")
		env := os.Getenv
		event("finalize", env("GITHUB_EVENT_NAME"), env("GITHUB_REF"), env("GITHUB_REPOSITORY"), a[2], env("GITHUB_RUN_ATTEMPT"))
		guard(a[2], a[3])
		finalize13(a[2], a[3], verifyRelease13Production)
	case "verify-artifact-bundle-13":
		check(len(a) == 6, "unexpected arguments")
		verifyArtifactBundle13(a[1], a[2], a[3], a[4], a[5])
	case "verify-release-13":
		check(len(a) == 4, "unexpected arguments")
		verifyRelease13Production(load13(a[1]), a[2], a[3])
	case "verify-device-material-13":
		check(len(a) == 2, "unexpected arguments")
		verifyDeviceMaterial13(a[1])
	case "upload-return-13":
		check(len(a) == 5, "unexpected arguments")
		guard(a[2], a[3])
		uploadReturn13(a[1], a[4], a[2], a[3], validateBuild13, verifyRelease13Production)
	case "receipt-internal":
		check(len(a) == 5, "unexpected arguments")
		generateInternalReceipt(a[1], a[2], a[3], a[4])
	case "prepare-recovery-auth":
		check(len(a) == 6, "unexpected arguments")
		prepareRecoveryAuth(a[1], a[2], a[3], a[4], a[5], validateBuild13)
	case "prepare-first-install-manifest":
		check(len(a) == 7, "unexpected arguments")
		prepareFirstInstallManifest(a[1], a[2], a[3], a[4], a[5], a[6], validateBuild13)
	case "sign-recovery-offline":
		check(len(a) == 8, "unexpected arguments")
		signRecoveryOffline(a[1], a[2], a[3], a[4], a[5], a[6], a[7])
	case "sign-p-offline":
		check(len(a) == 8, "unexpected arguments")
		signPOffline(a[1], a[2], a[3], a[4], a[5], a[6], a[7], validateBuild13)
	default:
		panic("command")
	}
}
