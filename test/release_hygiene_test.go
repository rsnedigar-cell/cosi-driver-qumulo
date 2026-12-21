package releasehygiene_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root, err := filepath.Abs(filepath.Join(filepath.Dir(file), ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}

func readRepoFile(t *testing.T, root, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

func parseDockerfileStages(t *testing.T, content string) ([]string, map[string][]string, map[string]string) {
	t.Helper()
	var order []string
	stages := map[string][]string{}
	fromLines := map[string]string{}
	current := ""
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
			fields := strings.Fields(trimmed)
			stage := ""
			for i := 0; i+1 < len(fields); i++ {
				if strings.EqualFold(fields[i], "AS") {
					stage = fields[i+1]
					break
				}
			}
			current = stage
			if stage != "" {
				order = append(order, stage)
				stages[stage] = nil
				fromLines[stage] = trimmed
			}
			continue
		}
		if current != "" {
			stages[current] = append(stages[current], line)
		}
	}
	return order, stages, fromLines
}

func TestDockerfileReleaseHygiene(t *testing.T) {
	root := repoRoot(t)
	content := readRepoFile(t, root, "Dockerfile")
	order, stages, fromLines := parseDockerfileStages(t, content)
	if len(order) == 0 {
		t.Fatal("Dockerfile has no named stages")
	}

	digestRE := regexp.MustCompile(`@sha256:[0-9a-f]{64}(?:[[:space:]]|$)`)
	fromCount := 0
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
			continue
		}
		fromCount++
		if !digestRE.MatchString(trimmed) {
			t.Errorf("FROM line is not digest-pinned: %q", trimmed)
		}
	}
	if fromCount == 0 {
		t.Fatal("Dockerfile has no FROM lines")
	}

	userRE := regexp.MustCompile(`(?m)^\s*USER\s+65532:65532\s*$`)
	for _, stage := range []string{"csi", "doctor", "cosi"} {
		body := strings.Join(stages[stage], "\n")
		if body == "" {
			t.Fatalf("missing Dockerfile stage %q", stage)
		}
		if !userRE.MatchString(body) {
			t.Errorf("stage %q must set USER 65532:65532", stage)
		}
		if regexp.MustCompile(`(?mi)^\s*USER\s+(0|root)\s*$`).MatchString(body) {
			t.Errorf("stage %q must not set a root USER", stage)
		}
	}

	csi := strings.Join(stages["csi"], "\n")
	if !regexp.MustCompile(`(?m)^RUN apk add --no-cache[^\n]*\btini\b`).MatchString(csi) {
		t.Error("CSI stage must install tini via apk add --no-cache")
	}
	if !strings.Contains(csi, "command -v tini") {
		t.Error("CSI stage must verify tini with command -v tini")
	}
	if !strings.Contains(csi, `ENTRYPOINT ["/sbin/tini", "--", "/qumulo-csi-driver"]`) {
		t.Error("CSI stage must run tini as PID 1 wrapping /qumulo-csi-driver")
	}
	if !strings.HasPrefix(fromLines["csi"], "FROM alpine:") {
		t.Errorf("CSI stage base = %q, want digest-pinned Alpine", fromLines["csi"])
	}

	doctor := strings.Join(stages["doctor"], "\n")
	if !strings.Contains(fromLines["doctor"], "gcr.io/distroless/static@sha256:") {
		t.Errorf("doctor stage base = %q, want digest-pinned distroless static", fromLines["doctor"])
	}
	for _, want := range []string{
		"COPY --from=build /out/qumulo-doctor /qumulo-doctor",
		`ENTRYPOINT ["/qumulo-doctor"]`,
	} {
		if !strings.Contains(doctor, want) {
			t.Errorf("doctor stage missing %q", want)
		}
	}

	build := strings.Join(stages["build"], "\n")
	for _, want := range []string{"/out/qumulo-doctor", "./cmd/qumulo-doctor"} {
		if !strings.Contains(build, want) {
			t.Errorf("build stage missing doctor build artifact %q", want)
		}
	}

	if order[len(order)-1] != "cosi" {
		t.Errorf("last Dockerfile stage = %q, want cosi as the default target", order[len(order)-1])
	}
	if !strings.Contains(strings.Join(stages["cosi"], "\n"), `ENTRYPOINT ["/qumulo-cosi-driver"]`) {
		t.Error("cosi stage must keep ENTRYPOINT [\"/qumulo-cosi-driver\"]")
	}
}

func TestNoMutableLatestImageTags(t *testing.T) {
	root := repoRoot(t)
	latestRE := regexp.MustCompile(`:latest(?:[^A-Za-z0-9_.-]|$)`)
	yamlTagLatestRE := regexp.MustCompile(`(?mi)^\s*tag\s*:\s*["']?latest["']?\s*$`)

	checkFile := func(rel string) {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if loc := latestRE.FindIndex(data); loc != nil {
			t.Errorf("mutable :latest tag found in %s near %q", rel, string(data[max(0, loc[0]-30):min(len(data), loc[1]+30)]))
		}
		if yamlTagLatestRE.Match(data) {
			t.Errorf("mutable tag: latest found in %s", rel)
		}
	}

	checkFile("Dockerfile")
	checkFile("deploy/helm/cosi-driver-qumulo/values.yaml")

	deployDir := filepath.Join(root, "deploy")
	err := filepath.WalkDir(deployDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		checkFile(filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("walk deploy/: %v", err)
	}
}

func TestReleaseMetadataFiles(t *testing.T) {
	root := repoRoot(t)

	codeowners := readRepoFile(t, root, ".github/CODEOWNERS")
	if strings.TrimSpace(codeowners) == "" {
		t.Fatal(".github/CODEOWNERS is empty")
	}
	if !strings.Contains(codeowners, "@rsnedigar-cell") {
		t.Error(".github/CODEOWNERS must assign ownership to @rsnedigar-cell")
	}
	for _, want := range []string{
		"internal/qumulo",
		"internal/driver",
		"internal/csidriver",
		"internal/dataset",
		"internal/policy",
		"internal/observability",
		"internal/doctor",
		"deploy/",
		".github/",
	} {
		if !strings.Contains(codeowners, want) {
			t.Errorf(".github/CODEOWNERS missing ownership entry for %q", want)
		}
	}

	known := readRepoFile(t, root, "docs/known-issues.md")
	if strings.TrimSpace(known) == "" {
		t.Fatal("docs/known-issues.md is empty")
	}
	lowerKnown := strings.ToLower(known)
	for _, want := range []string{
		"7.9.2.2",
		"7.10.0",
		"7.11.0",
		"?user=",
		"pagination",
		"if-match",
		"etag",
		"qumulo-doctor",
		"preflight",
		"lazy unmount",
		"openshift 4.22",
		"5.0",
		"scc",
		"selinux",
		"context=",
		"zero-copy",
		"read-only",
		"checkpoint",
		"resume",
		"pre-release",
		"v1.0",
	} {
		if !strings.Contains(lowerKnown, strings.ToLower(want)) {
			t.Errorf("docs/known-issues.md missing required topic %q", want)
		}
	}
	if regexp.MustCompile(`192\.168\.88\.`).MatchString(known) {
		t.Error("docs/known-issues.md must not contain disallowed internal IP addresses")
	}
	for _, secret := range []string{
		"PASTE_" + "THE_",
		"CHANGE" + "ME",
		"changeme",
		"AK" + "IA",
		"-----" + "BEGIN",
	} {
		if strings.Contains(known, secret) {
			t.Errorf("docs/known-issues.md contains placeholder or secret marker")
		}
	}
}

func asMap(t *testing.T, v any, path string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s is not a YAML mapping (got %T)", path, v)
	}
	return m
}

func TestReleaseWorkflow(t *testing.T) {
	root := repoRoot(t)
	raw := readRepoFile(t, root, ".github/workflows/release.yaml")

	var doc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("release.yaml is not valid YAML: %v", err)
	}
	if len(doc) == 0 {
		t.Fatal("release.yaml parsed as empty")
	}

	on := asMap(t, doc["on"], "on")
	push := asMap(t, on["push"], "on.push")
	var tagTriggers []string
	for _, item := range push["tags"].([]any) {
		tagTriggers = append(tagTriggers, fmt.Sprint(item))
	}
	foundSemverTrigger := false
	for _, trig := range tagTriggers {
		if trig == "v*.*.*" {
			foundSemverTrigger = true
		}
	}
	if !foundSemverTrigger {
		t.Errorf("on.push.tags = %v, want v*.*.*", tagTriggers)
	}
	dispatch := asMap(t, on["workflow_dispatch"], "on.workflow_dispatch")
	inputs := asMap(t, dispatch["inputs"], "on.workflow_dispatch.inputs")
	if _, ok := inputs["version"]; !ok {
		t.Error("workflow_dispatch must define a version input")
	}

	perms := asMap(t, doc["permissions"], "permissions")
	wantPerms := map[string]string{
		"contents": "read",
		"packages": "write",
		"id-token": "write",
	}
	if len(perms) != len(wantPerms) {
		t.Errorf("top-level permissions = %v, want strict least privilege %v", perms, wantPerms)
	}
	for k, want := range wantPerms {
		if got := fmt.Sprint(perms[k]); got != want {
			t.Errorf("permissions.%s = %q, want %q", k, got, want)
		}
	}

	jobs := asMap(t, doc["jobs"], "jobs")
	for _, jobName := range []string{"validate-tag", "build-and-scan", "helm-oci"} {
		if _, ok := jobs[jobName]; !ok {
			t.Errorf("release.yaml missing job %q", jobName)
		}
	}

	// Every action reference must be pinned to a full commit SHA.
	usesLineRE := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`)
	for _, m := range usesLineRE.FindAllStringSubmatch(raw, -1) {
		ref := m[1]
		if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(ref) {
			t.Errorf("action reference is not SHA-pinned: %q", ref)
		}
	}

	for _, want := range []string{
		// validate-tag
		`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`,
		"latest",
		"./hack/verify-release-hygiene.sh",
		"govulncheck",
		// build-and-scan
		"target: cosi",
		"target: csi",
		"target: doctor",
		"platforms: linux/amd64,linux/arm64",
		"trivy image",
		"--exit-code 1",
		"--severity CRITICAL,HIGH",
		"--ignore-unfixed=false",
		"spdx-json",
		"push: true",
		"sbom: true",
		"cosign sign --yes",
		// helm-oci
		"helm lint",
		"kubeconform",
		"helm package",
		`--version "${version}"`,
		`--app-version "${version}"`,
		"oci://ghcr.io/${owner}/charts",
		"helm push",
		"cosign sign --yes",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("release.yaml missing required fragment %q", want)
		}
	}

	// The CVE gate must run before any push/sign step.
	scanIdx := strings.Index(raw, "trivy image --exit-code 1")
	pushIdx := strings.Index(raw, "push: true")
	signIdx := strings.Index(raw, "cosign sign --yes")
	if scanIdx < 0 || pushIdx < 0 || signIdx < 0 {
		t.Fatal("missing trivy/push/sign markers in release.yaml")
	}
	if scanIdx > pushIdx {
		t.Error("Trivy CVE gate must run before image push")
	}
	if signIdx < pushIdx {
		t.Error("cosign signing must run after image push")
	}
}

func TestMakefileReleaseTargets(t *testing.T) {
	root := repoRoot(t)
	makefile := readRepoFile(t, root, "Makefile")

	for _, target := range []string{"build-doctor", "vulncheck", "helm-package-oci", "cve-scan", "release-verify"} {
		re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(target) + `:`)
		if !re.MatchString(makefile) {
			t.Errorf("Makefile missing target %q", target)
		}
	}
	if !regexp.MustCompile(`(?m)^build:.*build-doctor`).MatchString(makefile) {
		t.Error("Makefile build target must include build-doctor")
	}
	for _, want := range []string{
		"./cmd/qumulo-doctor",
		"govulncheck ./...",
		"helm lint",
		"helm package",
		"--version",
		"--app-version",
		"OCI_REGISTRY",
		"helm push",
		"latest|dev|main",
		"trivy image",
		"--severity HIGH,CRITICAL",
		"--ignore-unfixed=false",
		"--exit-code 1",
		"./hack/verify-release-hygiene.sh",
	} {
		if !strings.Contains(makefile, want) {
			t.Errorf("Makefile missing required fragment %q", want)
		}
	}
}

func TestVerifyReleaseHygieneScript(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "hack", "verify-release-hygiene.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("stat %s: %v", script, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatal("hack/verify-release-hygiene.sh must be executable")
	}
	content, err := os.ReadFile(script)
	if err != nil {
		t.Fatalf("read script: %v", err)
	}
	if !strings.HasPrefix(string(content), "#!/usr/bin/env bash\n") {
		t.Error("script must use a portable bash shebang")
	}
	if !strings.Contains(string(content), "set -euo pipefail") {
		t.Error("script must enable set -euo pipefail")
	}

	cmd := exec.Command(script)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hack/verify-release-hygiene.sh failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "OK") {
		t.Errorf("script output missing OK: %s", out)
	}
}
