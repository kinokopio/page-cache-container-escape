package targets

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// parseMountInfo finds the longest mount point containing path in the supplied
// /proc/<pid>/mountinfo content.
func parseMountInfo(data []byte, path string) (mountPoint, fstype string, ok bool) {
	cleanPath := filepath.Clean(path)
	bestLen := -1
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 7 {
			continue
		}
		sep := -1
		for i, f := range fields {
			if f == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(fields) {
			continue
		}
		mp := filepath.Clean(unescapeMountPath(fields[4]))
		prefix := strings.TrimRight(mp, "/") + "/"
		if mp != "/" && cleanPath != mp && !strings.HasPrefix(cleanPath, prefix) {
			continue
		}
		if len(mp) > bestLen {
			bestLen = len(mp)
			mountPoint = mp
			fstype = fields[sep+1]
			ok = true
		}
	}
	return mountPoint, fstype, ok
}

// MountInfoForPath returns the mount point and filesystem type backing path.
func MountInfoForPath(path string) (mountPoint, fstype string, ok bool) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", "", false
	}
	return parseMountInfo(data, path)
}

// PlaceholderPathPersistent reports whether path is backed by a mount that
// survives container recreation (for example an emptyDir volume) instead of
// the ephemeral overlay rootfs.
func PlaceholderPathPersistent(path string) (persistent bool, mountPoint, fstype string) {
	mp, ft, ok := MountInfoForPath(path)
	if !ok {
		return false, "", ""
	}
	persistent = !(filepath.Clean(mp) == "/" && ft == "overlay")
	return persistent, mp, ft
}

// DirectoryWritable reports whether the current user can write to dir.
func DirectoryWritable(dir string) bool {
	return syscall.Access(dir, 2) == nil // W_OK
}
