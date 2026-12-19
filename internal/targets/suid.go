package targets

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

type SUIDCandidateReport struct {
	Path   string
	Status string
	Detail string
}

var SUIDCandidatePaths = []string{
	"/bin/su",
	"/usr/bin/su",
	"/bin/mount",
	"/usr/bin/mount",
	"/bin/umount",
	"/usr/bin/umount",
	"/usr/bin/passwd",
	"/usr/bin/chsh",
	"/usr/bin/chfn",
	"/usr/bin/newgrp",
	"/usr/bin/gpasswd",
	"/usr/bin/sudo",
}

func NoNewPrivsEnabled() (bool, error) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "NoNewPrivs:") {
			fields := strings.Fields(line)
			return len(fields) >= 2 && fields[1] == "1", nil
		}
	}
	return false, fmt.Errorf("NoNewPrivs field not found")
}

func unescapeMountPath(path string) string {
	replacer := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return replacer.Replace(path)
}

func MountOptionsForPath(path string) (string, bool) {
	mountinfo, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", false
	}
	bestMount := ""
	bestOptions := ""
	for _, line := range strings.Split(string(mountinfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		mountPoint := unescapeMountPath(fields[4])
		if path != mountPoint && !strings.HasPrefix(path, strings.TrimRight(mountPoint, "/")+"/") {
			continue
		}
		if len(mountPoint) <= len(bestMount) {
			continue
		}
		bestMount = mountPoint
		bestOptions = fields[5]
	}
	if bestMount == "" {
		return "", false
	}
	return bestOptions, true
}

func InspectSUIDCandidates(minSize int) []SUIDCandidateReport {
	reports := make([]SUIDCandidateReport, 0, len(SUIDCandidatePaths))
	nnp, nnpErr := NoNewPrivsEnabled()
	for _, path := range SUIDCandidatePaths {
		info, err := os.Stat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				reports = append(reports, SUIDCandidateReport{Path: path, Status: "stat-error", Detail: err.Error()})
			}
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			reports = append(reports, SUIDCandidateReport{Path: path, Status: "unknown", Detail: "could not inspect owner uid"})
			continue
		}
		if info.Mode()&os.ModeSetuid == 0 || stat.Uid != 0 {
			continue
		}

		var blockers []string
		if info.Size() < int64(minSize) {
			blockers = append(blockers, fmt.Sprintf("too small for %d-byte payload/injector check", minSize))
		}
		if nnpErr == nil && nnp {
			blockers = append(blockers, "no_new_privs is enabled")
		}
		if opts, ok := MountOptionsForPath(path); ok && strings.Contains(","+opts+",", ",nosuid,") {
			blockers = append(blockers, "mounted with nosuid")
		}

		if len(blockers) > 0 {
			reports = append(reports, SUIDCandidateReport{Path: path, Status: "blocked", Detail: strings.Join(blockers, "; ")})
			continue
		}
		detail := fmt.Sprintf("setuid-root candidate, size %d", info.Size())
		if nnpErr != nil {
			detail += fmt.Sprintf("; no_new_privs unknown: %v", nnpErr)
		}
		reports = append(reports, SUIDCandidateReport{Path: path, Status: "candidate", Detail: detail})
	}
	return reports
}

func HasSUIDCandidate(reports []SUIDCandidateReport) bool {
	for _, r := range reports {
		if r.Status == "candidate" {
			return true
		}
	}
	return false
}

func FirstSUIDCandidate(reports []SUIDCandidateReport) string {
	for _, r := range reports {
		if r.Status == "candidate" {
			return r.Path
		}
	}
	return ""
}
