//go:build linux

package quality

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func platformDiskFreeMB(dir string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize) / (1024 * 1024)
}

func platformMemAvailMB() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return -1
	}
	defer f.Close()
	var availKB, freeKB int64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				availKB, _ = strconv.ParseInt(fields[1], 10, 64)
				break
			}
		} else if strings.HasPrefix(line, "MemFree:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				freeKB, _ = strconv.ParseInt(fields[1], 10, 64)
			}
		}
	}
	if availKB > 0 {
		return availKB / 1024
	}
	if freeKB > 0 {
		return freeKB / 1024
	}
	return -1
}
