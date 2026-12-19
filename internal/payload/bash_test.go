package payload

import (
	"strings"
	"testing"
)

func TestCommandAppendsRestoreAndExit(t *testing.T) {
	got := Command("id > /tmp/pwned", true)
	if !strings.Contains(got, "id > /tmp/pwned\necho 3 > /proc/sys/vm/drop_caches\nexit 0") {
		t.Fatalf("unexpected auto-restore command: %q", got)
	}
	manual := Command("id", false)
	if strings.Contains(manual, "drop_caches") || !strings.HasSuffix(manual, "\nexit 0") {
		t.Fatalf("unexpected manual command: %q", manual)
	}
}

func TestBashPayloadFormat(t *testing.T) {
	got := string(Bash("echo hi"))
	if got != "#!/bin/bash\necho hi\n" {
		t.Fatalf("unexpected bash payload: %q", got)
	}
}
