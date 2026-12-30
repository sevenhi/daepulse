package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"errors"
	"runtime"
	"runtime/debug"
)

type Bundle struct{ Manifest, Signature, Binary []byte }
type Identity struct {
	// SignedProductVersion comes only from the signed manifest. Build revision
	// cannot establish product version. Publishers must separately prove tag parity.
	SignedProductVersion   string
	BuildRevision          string
	Name, OS, Arch, SHA256 string
}

// ReverifyBeforeStop requires fresh bytes from the same pinned candidate
// file and an independently selected tag. Never pass a cached state digest.
func ReverifyBeforeStop(b Bundle, tag, current string) (Identity, error) {
	return recheck(productionKeys(), b, tag, current, runtime.GOOS, runtime.GOARCH)
}
func recheck(keys []ed25519.PublicKey, b Bundle, tag, current, os, arch string) (Identity, error) {
	m, a, e := verify(keys, b.Manifest, b.Signature, tag, current, arch)
	if e != nil {
		return Identity{}, e
	}
	if os != a.OS || int64(len(b.Binary)) != a.Size {
		return Identity{}, errors.New("wrong target or size")
	}
	sum := sha256.Sum256(b.Binary)
	if hex.EncodeToString(sum[:]) != a.SHA {
		return Identity{}, errors.New("digest mismatch")
	}
	if e = inspect(b.Binary, arch, m.Commit); e != nil {
		return Identity{}, e
	}
	return Identity{m.Version, m.Commit, a.Name, a.OS, a.Arch, a.SHA}, nil
}

func inspect(data []byte, arch, commit string) error {
	r := bytes.NewReader(data)
	f, e := elf.NewFile(r)
	if e != nil {
		return e
	}
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[arch]
	if machine == 0 || f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Type != elf.ET_EXEC || f.Machine != machine {
		return errors.New("wrong executable format")
	}
	entry := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return errors.New("dynamic ELF")
		}
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && f.Entry >= p.Vaddr && f.Entry-p.Vaddr < p.Filesz {
			entry = true
		}
	}
	if !entry {
		return errors.New("missing executable entry")
	}
	info, e := buildinfo.Read(r)
	if e != nil {
		return e
	}
	return checkBuild(info, commit, arch)
}
func checkBuild(info *debug.BuildInfo, commit, arch string) error {
	settings := map[string]string{}
	for _, s := range info.Settings {
		if _, ok := settings[s.Key]; ok {
			return errors.New("duplicate build setting")
		}
		settings[s.Key] = s.Value
	}
	if settings["GOARCH"] != arch || settings["GOOS"] != "linux" || info.Main.Path != "github.com/"+repo || info.Path != info.Main.Path+"/cmd/daepulse" || settings["vcs.revision"] != commit || settings["vcs.modified"] != "false" {
		return errors.New("build provenance mismatch")
	}
	return nil
}
