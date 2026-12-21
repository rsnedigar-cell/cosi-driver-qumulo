package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestShippedCommandInternalDependencySet is the P0-1 linkage regression
// guard: it records exactly which internal packages are linked into the
// shipped binaries. Any feature package wired into ./cmd/... changes this set
// and fails the test so the release impact is reviewed explicitly.
func TestShippedCommandInternalDependencySet(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test file path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, "list", "-deps", "./cmd/...")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("go list -deps ./cmd/...: %v: %s", err, strings.TrimSpace(string(ee.Stderr)))
		}
		t.Fatalf("go list -deps ./cmd/...: %v", err)
	}
	const repoPrefix = "github.com/rsnedigar-cell/cosi-driver-qumulo/"
	var got []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, repoPrefix+"internal/") {
			continue
		}
		got = append(got, strings.TrimPrefix(line, repoPrefix))
	}
	sort.Strings(got)
	got = compactStrings(got)
	want := []string{
		"internal/config",
		"internal/csidriver",
		"internal/doctor",
		"internal/driver",
		"internal/naming",
		"internal/policy",
		"internal/qumulo",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("internal packages linked into ./cmd/... changed:\n got: %v\nwant: %v", got, want)
	}
	// Explicitly keep the large unwired Wave B-F packages out of the shipped
	// binaries until the owner decides to enable them.
	for _, excluded := range []string{
		"internal/journal", "internal/dataset", "internal/observability",
	} {
		for _, pkg := range got {
			if pkg == excluded {
				t.Fatalf("unexpectedly linked internal package %q", excluded)
			}
		}
	}
}

func compactStrings(values []string) []string {
	if len(values) == 0 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}
