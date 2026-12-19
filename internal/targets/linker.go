package targets

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var LinkerPaths = []string{
	"/lib64/ld-linux-x86-64.so.2",
	"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
}

type LinkerCandidateReport struct {
	Path   string
	Status string
	Detail string
}

type LinkerEnsureResult struct {
	Path               string
	Size               int64
	Existing           bool
	CreatedPlaceholder bool
	Messages           []string
}

// EnsureLinker selects a usable existing dynamic linker, or creates a
// zero-filled placeholder at a missing linker path.
func EnsureLinker(injectorSize int) (*LinkerEnsureResult, error) {
	var (
		checked []string
		missing []string
	)
	for _, target := range LinkerPaths {
		info, err := os.Stat(target)
		if err != nil {
			if os.IsNotExist(err) {
				missing = append(missing, target)
			} else {
				checked = append(checked, fmt.Sprintf("%s: stat failed: %v", target, err))
			}
			continue
		}
		if info.Size() < int64(injectorSize) {
			checked = append(checked, fmt.Sprintf("%s: too small (%d < %d)", target, info.Size(), injectorSize))
			continue
		}
		return &LinkerEnsureResult{
			Path:     target,
			Size:     info.Size(),
			Existing: true,
			Messages: []string{fmt.Sprintf("existing linker candidate accepted: %s (%d bytes)", target, info.Size())},
		}, nil
	}

	// Prefer missing paths whose parent already exists (for example a mounted
	// /lib64 volume) before paths that require creating new directories.
	var missingExistingParent, missingOther []string
	for _, target := range missing {
		if info, err := os.Stat(filepath.Dir(target)); err == nil && info.IsDir() {
			missingExistingParent = append(missingExistingParent, target)
		} else {
			missingOther = append(missingOther, target)
		}
	}
	missing = append(missingExistingParent, missingOther...)

	for _, target := range missing {
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			checked = append(checked, fmt.Sprintf("%s: mkdir %s failed: %v", target, filepath.Dir(target), err))
			continue
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
		if err != nil {
			checked = append(checked, fmt.Sprintf("%s: create placeholder failed: %v", target, err))
			continue
		}
		_, werr := f.Write(make([]byte, injectorSize))
		f.Close()
		if werr != nil {
			checked = append(checked, fmt.Sprintf("%s: write placeholder failed: %v", target, werr))
			os.Remove(target)
			continue
		}
		return &LinkerEnsureResult{
			Path:               target,
			Size:               int64(injectorSize),
			CreatedPlaceholder: true,
			Messages:           []string{fmt.Sprintf("created placeholder linker: %s (%d bytes)", target, injectorSize)},
		}, nil
	}
	if len(checked) == 0 {
		return nil, fmt.Errorf("no dynamic linker candidates found")
	}
	return nil, fmt.Errorf("no usable dynamic linker candidate:\n      - %s", strings.Join(checked, "\n      - "))
}

func InspectLinkerCandidates(injectorSize int) []LinkerCandidateReport {
	reports := make([]LinkerCandidateReport, 0, len(LinkerPaths))
	for _, target := range LinkerPaths {
		info, err := os.Stat(target)
		if err == nil {
			if info.Size() < int64(injectorSize) {
				reports = append(reports, LinkerCandidateReport{
					Path:   target,
					Status: "too-small",
					Detail: fmt.Sprintf("size %d is smaller than injector size %d", info.Size(), injectorSize),
				})
				continue
			}
			reports = append(reports, LinkerCandidateReport{
				Path:   target,
				Status: "usable",
				Detail: fmt.Sprintf("existing linker size %d can hold injector", info.Size()),
			})
			continue
		}
		if !os.IsNotExist(err) {
			reports = append(reports, LinkerCandidateReport{Path: target, Status: "stat-error", Detail: err.Error()})
			continue
		}
		dir := filepath.Dir(target)
		dirInfo, dirErr := os.Stat(dir)
		switch {
		case dirErr != nil:
			reports = append(reports, LinkerCandidateReport{
				Path:   target,
				Status: "missing",
				Detail: fmt.Sprintf("parent %s is not currently accessible; placeholder creation would need mkdir permission", dir),
			})
		case !dirInfo.IsDir():
			reports = append(reports, LinkerCandidateReport{
				Path:   target,
				Status: "missing",
				Detail: fmt.Sprintf("parent %s exists but is not a directory", dir),
			})
		default:
			reports = append(reports, LinkerCandidateReport{
				Path:   target,
				Status: "missing",
				Detail: fmt.Sprintf("parent %s exists; placeholder creation still requires write permission", dir),
			})
		}
	}
	return reports
}

func FindUsableLinker(reports []LinkerCandidateReport) (LinkerCandidateReport, bool) {
	for _, r := range reports {
		if r.Status == "usable" {
			return r, true
		}
	}
	return LinkerCandidateReport{}, false
}

// FindPlaceholderCandidate returns a missing linker whose parent directory
// likely exists, so creating a placeholder is plausible.
func FindPlaceholderCandidate(reports []LinkerCandidateReport) (LinkerCandidateReport, bool) {
	for _, r := range reports {
		if r.Status == "missing" &&
			!strings.Contains(r.Detail, "not currently accessible") &&
			!strings.Contains(r.Detail, "not a directory") {
			return r, true
		}
	}
	return LinkerCandidateReport{}, false
}

func ClassifyLinkers(reports []LinkerCandidateReport) (exists bool, missing bool) {
	for _, r := range reports {
		switch r.Status {
		case "usable":
			exists = true
		case "missing":
			missing = true
		}
	}
	return exists, missing
}

// CanCreatePlaceholder reports whether EnsureLinker is likely able to create
// a runtime placeholder linker file for the current user (root can create
// missing parent directories; non-root needs a writable existing ancestor).
func CanCreatePlaceholder(reports []LinkerCandidateReport) (string, bool) {
	isRoot := os.Geteuid() == 0
	for _, r := range reports {
		if r.Status != "missing" {
			continue
		}
		if isRoot {
			return r.Path, true
		}
		dir := filepath.Dir(r.Path)
		cur := dir
		for {
			info, err := os.Stat(cur)
			if err == nil {
				if info.IsDir() && DirectoryWritable(cur) {
					return r.Path, true
				}
				break
			}
			if !os.IsNotExist(err) {
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	return "", false
}
