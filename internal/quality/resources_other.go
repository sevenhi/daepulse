//go:build !linux

package quality

func platformDiskFreeMB(_ string) int64 { return -1 }
func platformMemAvailMB() int64         { return -1 }
