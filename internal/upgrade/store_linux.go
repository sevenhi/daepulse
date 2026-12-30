package upgrade

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
)

var denied = errors.New("unsafe upgrade operation")
var busy = errors.New("upgrade in progress")

func randomID() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

type fileID struct{ Dev, Ino uint64 }
type vault struct {
	pin    *os.File
	dir    *os.File
	lockID fileID
	dev    uint64
}

const lockName = "upgrade.lock"
const stateName = "upgrade-state.json"

// The only constructor creates a fresh private temporary namespace.
// All state, backup and staging names are single components on one device.
func newVault() (*vault, error) {
	path, e := os.MkdirTemp("", "upgrade-")
	if e != nil {
		return nil, e
	}
	fd, e := syscall.Open(path, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	v := &vault{dir: os.NewFile(uintptr(fd), path)}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		v.dir.Close()
		return nil, denied
	}
	v.dev = st.Dev
	f, id, e := v.open(lockName, syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR, 0600)
	if e != nil {
		v.dir.Close()
		return nil, e
	}
	v.lockID = id
	v.pin = f
	if f.Sync() != nil || v.dir.Sync() != nil || v.save(record{Phase: idle}) != nil {
		f.Close()
		v.dir.Close()
		return nil, denied
	}
	return v, nil
}
func (v *vault) fd() int { return int(v.dir.Fd()) }
func (v *vault) open(name string, flags int, mode uint32) (*os.File, fileID, error) {
	var d, s syscall.Stat_t
	info, e := os.Lstat(v.dir.Name())
	if e != nil || !info.IsDir() || syscall.Fstat(v.fd(), &d) != nil || d.Mode&0777 != 0700 || d.Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Ino != d.Ino || info.Sys().(*syscall.Stat_t).Dev != v.dev || !safeName.MatchString(name) || strings.Contains(name, "..") {
		return nil, fileID{}, denied
	}
	fd, e := syscall.Openat(v.fd(), name, flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
	if e != nil {
		return nil, fileID{}, e
	}
	f := os.NewFile(uintptr(fd), name)
	if flags&syscall.O_CREAT != 0 && f.Chmod(os.FileMode(mode)) != nil {
		f.Close()
		return nil, fileID{}, denied
	}
	if syscall.Fstat(fd, &s) != nil || s.Dev != v.dev || s.Uid != d.Uid || s.Nlink != 1 || s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Mode&07777 != mode {
		f.Close()
		return nil, fileID{}, denied
	}
	return f, fileID{s.Dev, s.Ino}, nil
}

func (v *vault) lock() (*os.File, error) {
	f, id, e := v.open(lockName, syscall.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, busy
	}
	// Reopen with NOFOLLOW after flock to compare the directory entry.
	g, now, e := v.open(lockName, 0, 0600)
	if e == nil {
		g.Close()
	}
	if e != nil || id != now || id != v.lockID {
		f.Close()
		return nil, denied
	}
	return f, nil
}
func (v *vault) read(name string, mode uint32) ([]byte, fileID, error) {
	f, id, e := v.open(name, 0, mode)
	if e != nil {
		return nil, id, e
	}
	defer f.Close()
	limit := int64(binaryLimit)
	if mode == 0600 {
		limit = 1 << 20
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, id, denied
	}
	return b, id, e
}
func (v *vault) create(name string, data []byte, mode uint32) (fileID, error) {
	f, id, e := v.open(name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, mode)
	if e != nil {
		return id, e
	}
	defer f.Close()
	if _, e = f.Write(data); e != nil || f.Sync() != nil || v.dir.Sync() != nil {
		return id, denied
	}
	return id, nil
}
func (v *vault) remove(name string, id fileID, mode uint32) error {
	f, got, e := v.open(name, 0, mode)
	if errors.Is(e, syscall.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	defer f.Close()
	if got != id || name == lockName || syscall.Unlinkat(v.fd(), name) != nil {
		return denied
	}
	return v.dir.Sync()
}
func (v *vault) save(s record) error {
	s.Checksum = ""
	body, _ := json.Marshal(s)
	s.Checksum = digest(body)
	raw, e := json.Marshal(s)
	if e != nil {
		return e
	}
	tmp := "state-" + randomID()
	id, e := v.create(tmp, raw, 0600)
	if e != nil {
		return e
	}
	if e = syscall.Renameat(v.fd(), tmp, v.fd(), stateName); e != nil {
		v.remove(tmp, id, 0600)
		return e
	}
	return v.dir.Sync()
}
func (v *vault) load() (record, error) {
	var s record
	b, _, e := v.read(stateName, 0600)
	if e != nil || json.Unmarshal(b, &s) != nil {
		return record{}, denied
	}
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(b, canonical) || !s.valid() {
		return record{}, denied
	}
	sum := s.Checksum
	s.Checksum = ""
	body, _ := json.Marshal(s)
	if sum != digest(body) {
		return record{}, denied
	}
	return s, nil
}
