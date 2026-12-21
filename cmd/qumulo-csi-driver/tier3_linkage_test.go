package main

import (
	"context"
	"debug/elf"
	"debug/gosym"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestEnterpriseAndResilienceCodeIsLinked positively asserts that the CSI
// enterprise runtime and REST resilience implementation are present in the
// shipped binary. A package dependency alone is insufficient (a blank import
// would satisfy it), so the test also inspects .gopclntab for functions
// attributed to the concrete implementation files.
func TestEnterpriseAndResilienceCodeIsLinked(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test file path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	binPath := filepath.Join(t.TempDir(), "qumulo-csi-driver")
	cmd := exec.CommandContext(ctx, goBin, "build", "-o", binPath, "./cmd/qumulo-csi-driver")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/qumulo-csi-driver: %v\n%s", err, out)
	}

	listCmd := exec.CommandContext(ctx, goBin, "list", "-deps", "./cmd/qumulo-csi-driver")
	listCmd.Dir = repoRoot
	listCmd.Env = append(os.Environ(), "GOWORK=off")
	out, err := listCmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("go list -deps ./cmd/qumulo-csi-driver: %v: %s", err, strings.TrimSpace(string(ee.Stderr)))
		}
		t.Fatalf("go list -deps ./cmd/qumulo-csi-driver: %v", err)
	}
	deps := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		deps[strings.TrimSpace(line)] = true
	}
	const modulePrefix = "github.com/rsnedigar-cell/cosi-driver-qumulo/"
	for _, pkg := range []string{
		"internal/journal",
		"internal/dataset",
		"internal/policy",
		"internal/observability",
		"internal/csidriver",
		"internal/qumulo",
	} {
		if !deps[modulePrefix+pkg] {
			t.Errorf("package %s missing from go list -deps ./cmd/qumulo-csi-driver", pkg)
		}
	}

	counts, err := linkedFunctionCountsByFile(binPath)
	if err != nil {
		t.Fatalf("inspect linked functions: %v", err)
	}
	targets := []string{
		"internal/journal/store.go",
		"internal/dataset/binding.go",
		"internal/policy/guardrails.go",
		"internal/policy/audit.go",
		"internal/observability/tracing.go",
		"internal/qumulo/cache.go",
		"internal/qumulo/breaker.go",
		"internal/qumulo/admission.go",
	}
	var missing []string
	for _, target := range targets {
		if counts[target] <= 0 {
			missing = append(missing, target)
		}
	}
	if len(missing) > 0 {
		keys := make([]string, 0, len(counts))
		for k := range counts {
			for _, prefix := range []string{
				"internal/csidriver/", "internal/qumulo/", "internal/policy/",
				"internal/observability/", "internal/journal/", "internal/dataset/",
			} {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
					break
				}
			}
		}
		sort.Strings(keys)
		t.Fatalf("target source files not linked into qumulo-csi-driver: %v\nlinked internal files: %v", missing, keys)
	}
}

func linkedFunctionCountsByFile(binPath string) (map[string]int, error) {
	f, err := elf.Open(binPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	text := f.Section(".text")
	if text == nil {
		return nil, os.ErrInvalid
	}
	pcln := f.Section(".gopclntab")
	if pcln == nil {
		return nil, os.ErrInvalid
	}
	pclnData, err := pcln.Data()
	if err != nil {
		return nil, err
	}
	lineTable := gosym.NewLineTable(pclnData, text.Addr)
	table, err := gosym.NewTable(nil, lineTable)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int)
	for i := range table.Funcs {
		fn := &table.Funcs[i]
		src, _, _ := table.PCToLine(fn.Entry)
		if src == "" {
			continue
		}
		norm := filepath.ToSlash(src)
		if idx := strings.LastIndex(norm, "/internal/"); idx >= 0 {
			norm = norm[idx+1:]
		}
		counts[norm]++
	}
	return counts, nil
}
