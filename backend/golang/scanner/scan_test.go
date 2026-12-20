package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMaybeClearLogFile(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "scan.log")

	underLimit := strings.Repeat("line\n", maxAutoClearLogLines-1)
	if err := os.WriteFile(logPath, []byte(underLimit), 0644); err != nil {
		t.Fatalf("failed to write test log: %v", err)
	}

	cleared, err := maybeClearLogFile(logPath, maxAutoClearLogLines)
	if err != nil {
		t.Fatalf("maybeClearLogFile returned unexpected error: %v", err)
	}
	if cleared {
		t.Fatalf("expected log below %d lines not to be cleared", maxAutoClearLogLines)
	}

	atLimit := strings.Repeat("line\n", maxAutoClearLogLines)
	if err := os.WriteFile(logPath, []byte(atLimit), 0644); err != nil {
		t.Fatalf("failed to write test log at limit: %v", err)
	}

	cleared, err = maybeClearLogFile(logPath, maxAutoClearLogLines)
	if err != nil {
		t.Fatalf("maybeClearLogFile returned unexpected error at limit: %v", err)
	}
	if !cleared {
		t.Fatalf("expected log with %d lines to be cleared", maxAutoClearLogLines)
	}

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("failed to stat cleared log: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("expected cleared log size 0, got %d", info.Size())
	}
}
