package releasehygiene_test

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// ---------------------------------------------------------------------------
// Dockerfile parser used to test the effective final configuration rather
// than the mere presence of an instruction.
// ---------------------------------------------------------------------------
type dockerInstruction struct {
	Keyword string
	Args    string
}

type dockerStage struct {
	Name         string
	Base         string
	External     bool
	User         string
	Entrypoint   []string
	Instructions []dockerInstruction
}

func dockerfileLogicalInstructions(content string) ([]dockerInstruction, error) {
	var out []dockerInstruction
	var buf string
	continuing := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if continuing {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			buf += " " + trimmed
		} else {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			buf = trimmed
		}
		if strings.HasSuffix(buf, "\\") {
			buf = strings.TrimRight(strings.TrimSuffix(buf, "\\"), " \t")
			continuing = true
			continue
		}
		continuing = false
		parts := strings.SplitN(buf, " ", 2)
		args := ""
		if len(parts) == 2 {
			args = strings.TrimSpace(parts[1])
		}
		out = append(out, dockerInstruction{Keyword: strings.ToUpper(parts[0]), Args: args})
	}
	if continuing {
		return nil, fmt.Errorf("dangling line continuation")
	}
	return out, nil
}

func dockerfileTokens(args string) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	for _, r := range args {
		if quote != 0 {
			cur.WriteRune(r)
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			cur.WriteRune(r)
			continue
		}
		if r == ' ' || r == '\t' || r == '\n' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func parseDockerfileStages(content string) ([]dockerStage, error) {
	instructions, err := dockerfileLogicalInstructions(content)
	if err != nil {
		return nil, err
	}
	var stages []dockerStage
	byName := map[string]*dockerStage{}
	var current *dockerStage
	for _, inst := range instructions {
		if inst.Keyword == "FROM" {
			tokens := dockerfileTokens(inst.Args)
			for len(tokens) > 0 && strings.HasPrefix(tokens[0], "--") {
				tokens = tokens[1:]
			}
			if len(tokens) == 0 {
				return nil, fmt.Errorf("FROM without image: %q", inst.Args)
			}
			base := tokens[0]
			name := fmt.Sprintf("%d", len(stages))
			if len(tokens) >= 3 && strings.EqualFold(tokens[1], "AS") {
				name = tokens[2]
			}
			stage := dockerStage{Name: name, Base: base, External: true}
			if parent, ok := byName[strings.ToLower(base)]; ok {
				stage.External = false
				stage.User = parent.User
				stage.Entrypoint = append([]string(nil), parent.Entrypoint...)
			} else if !regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`).MatchString(base) {
				return nil, fmt.Errorf("FROM line is not digest-pinned: %q", base)
			}
			stages = append(stages, stage)
			current = &stages[len(stages)-1]
			byName[strings.ToLower(name)] = current
			continue
		}
		if current == nil {
			continue
		}
		current.Instructions = append(current.Instructions, inst)
		switch inst.Keyword {
		case "USER":
			current.User = strings.TrimSpace(inst.Args)
		case "ENTRYPOINT":
			value := strings.TrimSpace(inst.Args)
			if strings.HasPrefix(value, "[") {
				var ep []string
				if err := json.Unmarshal([]byte(value), &ep); err != nil {
					return nil, fmt.Errorf("invalid ENTRYPOINT JSON %q: %v", value, err)
				}
				current.Entrypoint = ep
			} else {
				current.Entrypoint = []string{"/bin/sh", "-c", value}
			}
		}
	}
	if len(stages) == 0 {
		return nil, fmt.Errorf("no FROM lines")
	}
	return stages, nil
}

func stageByName(stages []dockerStage, name string) *dockerStage {
	for i := range stages {
		if strings.EqualFold(stages[i].Name, name) {
			return &stages[i]
		}
	}
	return nil
}

func validateDockerfile(content string) error {
	stages, err := parseDockerfileStages(content)
	if err != nil {
		return err
	}
	want := map[string]struct {
		user string
		ep   []string
	}{
		"csi":    {user: "65532:65532", ep: []string{"/sbin/tini", "--", "/qumulo-csi-driver"}},
		"doctor": {user: "65532:65532", ep: []string{"/qumulo-doctor"}},
		"cosi":   {user: "65532:65532", ep: []string{"/qumulo-cosi-driver"}},
	}
	for name, expected := range want {
		stage := stageByName(stages, name)
		if stage == nil {
			return fmt.Errorf("missing stage %q", name)
		}
		if stage.User != expected.user {
			return fmt.Errorf("stage %q effective USER = %q, want exact %q", name, stage.User, expected.user)
		}
		if strings.Join(stage.Entrypoint, "\x00") != strings.Join(expected.ep, "\x00") {
			return fmt.Errorf("stage %q effective ENTRYPOINT = %v, want %v", name, stage.Entrypoint, expected.ep)
		}
	}
	csi := stageByName(stages, "csi")
	if !strings.HasPrefix(csi.Base, "alpine:") {
		return fmt.Errorf("csi base = %q, want alpine", csi.Base)
	}
	var runs []string
	for _, inst := range csi.Instructions {
		if inst.Keyword == "RUN" {
			runs = append(runs, inst.Args)
		}
	}
	runText := strings.Join(runs, "\n")
	if !regexp.MustCompile(`apk add --no-cache[^\n]*\btini\b`).MatchString(runText) {
		return fmt.Errorf("csi stage does not install tini")
	}
	if !strings.Contains(runText, "command -v tini") {
		return fmt.Errorf("csi stage does not verify tini")
	}
	if !strings.HasPrefix(stageByName(stages, "doctor").Base, "gcr.io/distroless/static@sha256:") {
		return fmt.Errorf("doctor base is not pinned distroless static")
	}
	if !strings.HasPrefix(stageByName(stages, "cosi").Base, "gcr.io/distroless/static@sha256:") {
		return fmt.Errorf("cosi base is not pinned distroless static")
	}
	if !strings.EqualFold(stages[len(stages)-1].Name, "cosi") {
		return fmt.Errorf("last stage = %q, want cosi", stages[len(stages)-1].Name)
	}
	build := stageByName(stages, "build")
	if build == nil {
		return fmt.Errorf("missing build stage")
	}
	var buildText []string
	for _, inst := range build.Instructions {
		buildText = append(buildText, inst.Args)
	}
	joinedBuild := strings.Join(buildText, "\n")
	for _, needle := range []string{"/out/qumulo-doctor", "./cmd/qumulo-doctor", "/out/qumulo-cosi-driver", "/out/qumulo-csi-driver"} {
		if !strings.Contains(joinedBuild, needle) {
			return fmt.Errorf("build stage missing %q", needle)
		}
	}
	return nil
}

func TestDockerfileReleaseHygiene(t *testing.T) {
	root := repoRoot(t)
	content := readRepoFile(t, root, "Dockerfile")
	if err := validateDockerfile(content); err != nil {
		t.Fatalf("Dockerfile release hygiene failed: %v", err)
	}
}

func TestDockerfileRejectsRootOrEntrypointOverrides(t *testing.T) {
	root := repoRoot(t)
	base := readRepoFile(t, root, "Dockerfile")

	// A later USER 0:0 must fail: presence of an earlier nonroot USER is not
	// enough to prove the effective built config.
	rootOverride := strings.Replace(
		base,
		"ENTRYPOINT [\"/sbin/tini\", \"--\", \"/qumulo-csi-driver\"]\n",
		"ENTRYPOINT [\"/sbin/tini\", \"--\", \"/qumulo-csi-driver\"]\nUSER 0:0\n",
		1,
	)
	if rootOverride == base {
		t.Fatal("failed to build USER override fixture")
	}
	if err := validateDockerfile(rootOverride); err == nil {
		t.Fatal("effective USER 0:0 override was accepted")
	}

	entrypointOverride := strings.Replace(
		base,
		"ENTRYPOINT [\"/sbin/tini\", \"--\", \"/qumulo-csi-driver\"]\n",
		"ENTRYPOINT [\"/sbin/tini\", \"--\", \"/qumulo-csi-driver\"]\nENTRYPOINT [\"/bin/sh\"]\n",
		1,
	)
	if entrypointOverride == base {
		t.Fatal("failed to build ENTRYPOINT override fixture")
	}
	if err := validateDockerfile(entrypointOverride); err == nil {
		t.Fatal("effective ENTRYPOINT override was accepted")
	}

	// Digest text in a comment must not satisfy base-image pinning.
	unpinned := strings.Replace(
		base,
		"FROM alpine:3.24.1@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b AS csi",
		"FROM alpine:3.24.1 AS csi # @sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b",
		1,
	)
	if unpinned == base {
		t.Fatal("failed to build unpinned FROM fixture")
	}
	if err := validateDockerfile(unpinned); err == nil {
		t.Fatal("unpinned FROM line with digest in a trailing comment was accepted")
	}
}

// ---------------------------------------------------------------------------
// Release workflow checks.
// ---------------------------------------------------------------------------
func asMap(t *testing.T, v any, path string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s is not a YAML mapping (got %T)", path, v)
	}
	return m
}

func asSlice(t *testing.T, v any, path string) []any {
	t.Helper()
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("%s is not a YAML sequence (got %T)", path, v)
	}
	return s
}

func parseReleaseWorkflow(t *testing.T) (string, map[string]any) {
	t.Helper()
	root := repoRoot(t)
	raw := readRepoFile(t, root, ".github/workflows/release.yaml")
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("release.yaml is not valid YAML: %v", err)
	}
	return raw, doc
}

func jobMap(t *testing.T, doc map[string]any, name string) map[string]any {
	t.Helper()
	jobs := asMap(t, doc["jobs"], "jobs")
	job, ok := jobs[name]
	if !ok {
		t.Fatalf("release.yaml missing job %q", name)
	}
	return asMap(t, job, "jobs."+name)
}

func jobSteps(t *testing.T, job map[string]any, jobName string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for i, item := range asSlice(t, job["steps"], "jobs."+jobName+".steps") {
		out = append(out, asMap(t, item, fmt.Sprintf("jobs.%s.steps[%d]", jobName, i)))
	}
	return out
}

func stepRunByName(t *testing.T, steps []map[string]any, prefix string) string {
	t.Helper()
	for _, step := range steps {
		name, _ := step["name"].(string)
		if strings.HasPrefix(name, prefix) {
			run, ok := step["run"].(string)
			if !ok {
				t.Fatalf("step %q has no run script", name)
			}
			return run
		}
	}
	t.Fatalf("step with name prefix %q not found", prefix)
	return ""
}

func stepRunByID(t *testing.T, steps []map[string]any, id string) string {
	t.Helper()
	for _, step := range steps {
		if step["id"] == id {
			run, ok := step["run"].(string)
			if !ok {
				t.Fatalf("step id %q has no run script", id)
			}
			return run
		}
	}
	t.Fatalf("step with id %q not found", id)
	return ""
}

func TestReleaseWorkflow(t *testing.T) {
	raw, doc := parseReleaseWorkflow(t)

	on := asMap(t, doc["on"], "on")
	push := asMap(t, on["push"], "on.push")
	var tagTriggers []string
	for _, item := range asSlice(t, push["tags"], "on.push.tags") {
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

	// Least privilege at the workflow level: publication/signing permissions
	// exist only on the promotion and Helm jobs.
	perms := asMap(t, doc["permissions"], "permissions")
	if len(perms) != 1 || fmt.Sprint(perms["contents"]) != "read" {
		t.Errorf("top-level permissions = %v, want only contents: read", perms)
	}
	for _, jobName := range []string{"validate-tag", "build-and-scan"} {
		job := jobMap(t, doc, jobName)
		jp := asMap(t, job["permissions"], "jobs."+jobName+".permissions")
		if len(jp) != 1 || fmt.Sprint(jp["contents"]) != "read" {
			t.Errorf("jobs.%s permissions = %v, want only contents: read", jobName, jp)
		}
		for _, forbidden := range []string{"packages", "id-token"} {
			if _, ok := jp[forbidden]; ok {
				t.Errorf("jobs.%s must not grant %s", jobName, forbidden)
			}
		}
	}
	for _, jobName := range []string{"promote-image", "helm-oci"} {
		job := jobMap(t, doc, jobName)
		jp := asMap(t, job["permissions"], "jobs."+jobName+".permissions")
		want := map[string]string{"contents": "read", "packages": "write", "id-token": "write"}
		if len(jp) != len(want) {
			t.Errorf("jobs.%s permissions = %v, want %v", jobName, jp, want)
		}
		for k, v := range want {
			if fmt.Sprint(jp[k]) != v {
				t.Errorf("jobs.%s.permissions.%s = %q, want %q", jobName, k, jp[k], v)
			}
		}
		env := asMap(t, job["environment"], "jobs."+jobName+".environment")
		if got := fmt.Sprint(env["name"]); got != "release" {
			t.Errorf("jobs.%s.environment.name = %q, want tag-restricted release environment", jobName, got)
		}
	}

	buildJob := jobMap(t, doc, "build-and-scan")
	matrix := asMap(t, buildJob["strategy"], "jobs.build-and-scan.strategy")
	matrixMap := asMap(t, matrix["matrix"], "jobs.build-and-scan.strategy.matrix")
	include := asSlice(t, matrixMap["include"], "jobs.build-and-scan.strategy.matrix.include")
	repos := map[string]string{}
	targets := map[string]bool{}
	suffixes := map[string]string{}
	for i, item := range include {
		entry := asMap(t, item, fmt.Sprintf("matrix.include[%d]", i))
		target := fmt.Sprint(entry["target"])
		repo := fmt.Sprint(entry["repository"])
		suffix := fmt.Sprint(entry["tag_suffix"])
		targets[target] = true
		suffixes[target] = suffix
		if repo == "" || repo == "<nil>" {
			t.Errorf("matrix target %q has no repository", target)
		}
		if previous, ok := repos[repo]; ok {
			pair := previous + "+" + target
			if pair != "cosi+csi" && pair != "csi+cosi" {
				t.Errorf("matrix repository %q is shared by unexpected targets %q and %q", repo, previous, target)
			}
		}
		repos[repo] = target
	}
	for _, target := range []string{"cosi", "csi", "doctor"} {
		if !targets[target] {
			t.Errorf("matrix missing target %q", target)
		}
	}
	// One CSI image naming scheme: same repository as COSI with a -csi tag
	// suffix, matching Helm/Kustomize/Makefile; doctor stays in its own repo.
	if repos["ghcr.io/rsnedigar-cell/cosi-driver-qumulo-csi"] != "" {
		t.Error("release matrix must not publish CSI to a separate -csi repository")
	}
	if suffixes["cosi"] != "" || suffixes["csi"] != "-csi" || suffixes["doctor"] != "" {
		t.Errorf("matrix tag suffixes = %v, want cosi='' csi='-csi' doctor=''", suffixes)
	}
	if strings.Contains(raw, "IMAGE_CSI") || strings.Contains(raw, "cosi-driver-qumulo-csi") {
		t.Error("release.yaml must not reference a separate CSI repository; CSI is IMAGE with the -csi tag suffix")
	}

	promoteJob := jobMap(t, doc, "promote-image")
	helmJob := jobMap(t, doc, "helm-oci")
	if !containsNeeds(t, promoteJob["needs"], "build-and-scan") {
		t.Error("promote-image must depend on build-and-scan")
	}
	if !containsNeeds(t, helmJob["needs"], "promote-image") {
		t.Error("helm-oci must depend on promote-image")
	}

	// Every action reference must be pinned to a full commit SHA.
	usesLineRE := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`)
	for _, m := range usesLineRE.FindAllStringSubmatch(raw, -1) {
		ref := m[1]
		if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(ref) {
			t.Errorf("action reference is not SHA-pinned: %q", ref)
		}
	}

	// Build once into an OCI layout; never rebuild/push from this job.
	if count := strings.Count(raw, "uses: docker/build-push-action@"); count != 1 {
		t.Errorf("release.yaml must build once per target (found %d build-push-action uses)", count)
	}
	if strings.Contains(raw, "push: true") {
		t.Error("build-and-scan must not push images; promotion is a separate job")
	}
	if count := strings.Count(raw, "trivy image --exit-code 1"); count != 1 {
		t.Errorf("release.yaml must run one explicit per-platform Trivy scan loop, found %d scan invocations", count)
	}
	if strings.Contains(raw, `--input "dist/${{ matrix.target }}-oci.tar"`) || strings.Contains(raw, `--input "dist/${TARGET}-oci.tar"`) {
		t.Error("Trivy must not scan the raw OCI tar archive; it must scan each platform child digest explicitly")
	}
	if !strings.Contains(raw, `--input "${layout}@${digest}"`) {
		t.Error("Trivy must be given the extracted layout plus explicit platform child digest")
	}
	if !strings.Contains(raw, "for arch in amd64 arm64") {
		t.Error("Trivy/SBOM loop must explicitly cover linux/amd64 and linux/arm64")
	}
	for _, want := range []string{
		// tag validation and metadata
		`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`,
		`git rev-parse --verify "${REF}^{commit}"`,
		`"${REF}" != refs/tags/*`,
		`"${raw}" != "${REF_NAME}"`,
		`"${resolved}" != "${EVENT_SHA}"`,
		"latest",
		"./hack/verify-release-hygiene.sh",
		"govulncheck",
		// build once, pin build images, scan every platform digest
		"target: cosi",
		"target: csi",
		"target: doctor",
		"platforms: linux/amd64,linux/arm64",
		"type=oci,dest=dist/${{ matrix.target }}-oci.tar",
		"EXPECTED_USER: \"65532:65532\"",
		".config.User",
		".config.Entrypoint",
		"trivy image --exit-code 1",
		"--severity CRITICAL,HIGH",
		"--ignore-unfixed=false",
		"spdx-json",
		"sbom: true",
		"tonistiigi/binfmt:qemu-v9.2.2@sha256:",
		"moby/buildkit:v0.29.0@sha256:",
		"image=moby/buildkit:v0.29.0@sha256:",
		"version: v0.39.1",
		// promotion
		"crane push",
		"crane digest",
		"cosign sign --yes",
		"crane tag",
		"existing tag",
		"github.ref_type == 'tag' && startsWith(github.ref, 'refs/tags/v')",
		// helm packaging/digests
		"helm lint",
		"kubeconform",
		"helm package",
		`--version "${version}"`,
		`--app-version "${version}"`,
		"image.digest",
		"csi.imageDigest",
		"helm template release",
		"203.0.113.0/24",
		"oci://ghcr.io/${owner}/charts",
		"helm push",
		`>"${log}" 2>&1`,
		"digest_lines",
		"crane copy",
		"rendered deployment image is not digest-pinned",
		"@sha256:[0-9a-f]{64}$",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("release.yaml missing required fragment %q", want)
		}
	}
	if strings.Contains(raw, "10.0.0.0/8") {
		t.Error("release.yaml must use RFC 5737 test ranges, not RFC1918 addresses")
	}
	if strings.Contains(raw, "tonistiigi/binfmt:latest") || strings.Contains(raw, "moby/buildkit:latest") {
		t.Error("release.yaml must not use mutable build images")
	}

	// Promotion: scanned digest push -> sign -> tag exposure, and reject an
	// existing release tag that resolves to a different digest.
	promoteSteps := jobSteps(t, promoteJob, "promote-image")
	promoteRun := stepRunByID(t, promoteSteps, "promote")
	for _, order := range [][2]string{
		{"crane push", "cosign sign --yes"},
		{"cosign sign --yes", "crane tag"},
		{"existing", "crane push"},
	} {
		a := strings.Index(promoteRun, order[0])
		b := strings.Index(promoteRun, order[1])
		if a < 0 || b < 0 || a > b {
			t.Errorf("promote-image order invalid: %q must precede %q", order[0], order[1])
		}
	}
	if !strings.Contains(promoteRun, `"${existing}" != "${expected}"`) {
		t.Error("promote-image must reject an existing tag resolving to a different digest")
	}

	// Helm push: capture stderr+stdout, require exactly one valid digest,
	// confirm descriptor, copy by digest, sign before tagging release version.
	helmSteps := jobSteps(t, helmJob, "helm-oci")
	helmPushRun := stepRunByName(t, helmSteps, "Push staged chart")
	if strings.Contains(helmPushRun, `output="$(helm push`) {
		t.Error("helm push digest capture must not drop stderr")
	}
	for _, want := range []string{
		`helm push "${package}" "${staging_root}" >"${log}" 2>&1`,
		`"${#digest_lines[@]}" -ne 1`,
		`^sha256:[0-9a-f]{64}$`,
		`crane digest "${staging_ref}"`,
		`crane copy`,
		`cosign sign --yes "${final_repo}@${digest}"`,
	} {
		if !strings.Contains(helmPushRun, want) {
			t.Errorf("helm push/sign step missing %q", want)
		}
	}
	signIdx := strings.Index(helmPushRun, `cosign sign --yes`)
	tagIdx := strings.Index(helmPushRun, `crane tag`)
	if signIdx < 0 || tagIdx < 0 || signIdx > tagIdx {
		t.Error("Helm chart must be signed by digest before the release chart tag is exposed")
	}
}

func TestReleaseVersionGateBuildsAndChecksAllBinaries(t *testing.T) {
	_, doc := parseReleaseWorkflow(t)
	steps := jobSteps(t, jobMap(t, doc, "validate-tag"), "validate-tag")
	doctorSource := stepRunByName(t, steps, "Verify doctor source version alignment")
	builtVersions := stepRunByName(t, steps, "Verify built binary version output")

	for _, target := range []string{"qumulo-cosi-driver", "qumulo-csi-driver", "qumulo-doctor"} {
		if !strings.Contains(builtVersions, target) {
			t.Errorf("built binary version gate does not loop over %s", target)
		}
	}
	for _, want := range []string{"go build -ldflags", "-X main.version=${VERSION}", "--version", `if [[ "${actual}" != "${VERSION}" ]]`} {
		if !strings.Contains(builtVersions, want) {
			t.Errorf("built binary version gate missing %q", want)
		}
	}

	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not available")
	}
	newFixture := func() string {
		t.Helper()
		dir := t.TempDir()
		writeFixtureFile(t, dir, "go.mod", "module versionfixture\n\ngo 1.23\n")
		program := `package main
import (
    "fmt"
    "os"
)
var version = "0.2.0"
func main() {
    if len(os.Args) == 2 && os.Args[1] == "--version" {
        fmt.Println(version)
        return
    }
    os.Exit(2)
}
`
		for _, target := range []string{"qumulo-cosi-driver", "qumulo-csi-driver", "qumulo-doctor"} {
			writeFixtureFile(t, dir, "cmd/"+target+"/main.go", program)
		}
		return dir
	}
	run := func(dir, script string) (string, error) {
		t.Helper()
		cmd := exec.Command("bash", "-c", script)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "VERSION=1.0.0")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	dir := newFixture()
	if out, err := run(dir, builtVersions); err != nil {
		t.Fatalf("aligned ldflags version fixture was rejected: %v\n%s", err, out)
	}
	// A binary that ignores main.version must fail even though go build -X
	// succeeds. Doctor is included explicitly rather than trusted by source text.
	badDoctor := `package main
import (
    "fmt"
    "os"
)
var version = "0.2.0"
var reported = "0.2.0"
func main() {
    if len(os.Args) == 2 && os.Args[1] == "--version" {
        fmt.Println(reported)
        return
    }
    os.Exit(2)
}
`
	writeFixtureFile(t, dir, "cmd/qumulo-doctor/main.go", badDoctor)
	if out, err := run(dir, builtVersions); err == nil || !strings.Contains(out, "qumulo-doctor") {
		t.Fatalf("doctor binary version drift was not rejected (err=%v):\n%s", err, out)
	}

	writeFixtureFile(t, dir, "cmd/qumulo-doctor/main.go", "package main\nvar version = \"1.0.0\"\n")
	if out, err := run(dir, doctorSource); err != nil {
		t.Fatalf("aligned doctor source fixture was rejected: %v\n%s", err, out)
	}
	writeFixtureFile(t, dir, "cmd/qumulo-doctor/main.go", "package main\nvar version = \"0.2.0\"\n")
	if out, err := run(dir, doctorSource); err == nil || !strings.Contains(out, "cmd/qumulo-doctor/main.go") {
		t.Fatalf("doctor source version drift was not rejected (err=%v):\n%s", err, out)
	}
}

func TestReleaseSBOMRetentionAndReleaseAssets(t *testing.T) {
	raw, doc := parseReleaseWorkflow(t)
	if strings.Contains(raw, "retention-days: 30") {
		t.Error("P2-D: SBOM/image artifact retention must not remain 30 days")
	}
	if !strings.Contains(raw, "retention-days: 90") {
		t.Error("P2-D: SBOM/image artifact retention must be 90 days")
	}
	job := jobMap(t, doc, "release-assets")
	for _, need := range []string{"validate-tag", "build-and-scan", "promote-image", "helm-oci"} {
		if !containsNeeds(t, job["needs"], need) {
			t.Errorf("release-assets must depend on %s", need)
		}
	}
	perms := asMap(t, job["permissions"], "jobs.release-assets.permissions")
	if len(perms) != 1 || fmt.Sprint(perms["contents"]) != "write" {
		t.Errorf("release-assets permissions = %v, want only contents: write", perms)
	}
	steps := jobSteps(t, job, "release-assets")
	if len(steps) != 2 {
		t.Fatalf("release-assets steps = %d, want download plus release upload", len(steps))
	}
	release := asMap(t, steps[1]["with"], "release-assets upload inputs")
	files := fmt.Sprint(release["files"])
	for _, target := range []string{"cosi", "csi", "doctor"} {
		for _, arch := range []string{"amd64", "arm64"} {
			name := fmt.Sprintf("incoming/%s-%s.spdx.json", target, arch)
			if !strings.Contains(files, name) {
				t.Errorf("release assets missing %s", name)
			}
		}
	}
	if release["fail_on_unmatched_files"] != true {
		t.Error("release asset upload must fail when any SBOM is missing")
	}
	if fmt.Sprint(release["tag_name"]) != "${{ needs.validate-tag.outputs.tag }}" {
		t.Errorf("release asset tag_name = %v", release["tag_name"])
	}
}

func containsNeeds(t *testing.T, value any, want string) bool {
	t.Helper()
	switch v := value.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if fmt.Sprint(item) == want {
				return true
			}
		}
	}
	return false
}

func TestReleaseTagValidationRejectsBranchAndMismatchedDispatch(t *testing.T) {
	_, doc := parseReleaseWorkflow(t)
	validateJob := jobMap(t, doc, "validate-tag")
	steps := jobSteps(t, validateJob, "validate-tag")
	script := stepRunByName(t, steps, "Enforce exact protected semver tag")

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README")
	runGit("commit", "-q", "-m", "init")
	commit := runGit("rev-parse", "HEAD")
	runGit("tag", "v1.2.3")

	runValidation := func(env map[string]string) (string, error) {
		t.Helper()
		outFile := filepath.Join(t.TempDir(), "github-output")
		cmd := exec.Command("bash", "-c", script)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"PATH="+os.Getenv("PATH"),
			"GITHUB_OUTPUT="+outFile,
		)
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		out, err := cmd.CombinedOutput()
		outputs := ""
		if data, readErr := os.ReadFile(outFile); readErr == nil {
			outputs = string(data)
		}
		return outputs + "\n" + string(out), err
	}

	validPush := map[string]string{
		"EVENT_NAME": "push", "REF_TYPE": "tag", "REF_NAME": "v1.2.3",
		"REF": "refs/tags/v1.2.3", "EVENT_SHA": commit, "REQUESTED_VERSION": "",
	}
	out, err := runValidation(validPush)
	if err != nil {
		t.Fatalf("valid tag push rejected: %v\n%s", err, out)
	}
	for _, want := range []string{"tag=v1.2.3", "version=1.2.3", "commit=" + commit} {
		if !strings.Contains(out, want) {
			t.Errorf("validation output missing %q: %s", want, out)
		}
	}

	validDispatch := map[string]string{
		"EVENT_NAME": "workflow_dispatch", "REF_TYPE": "tag", "REF_NAME": "v1.2.3",
		"REF": "refs/tags/v1.2.3", "EVENT_SHA": commit, "REQUESTED_VERSION": "v1.2.3",
	}
	if out, err := runValidation(validDispatch); err != nil {
		t.Fatalf("valid dispatch on exact tag rejected: %v\n%s", err, out)
	}

	badCases := map[string]map[string]string{
		"dispatch from branch": {
			"EVENT_NAME": "workflow_dispatch", "REF_TYPE": "branch", "REF_NAME": "main",
			"REF": "refs/heads/main", "EVENT_SHA": commit, "REQUESTED_VERSION": "v1.2.3",
		},
		"dispatch version mismatch": {
			"EVENT_NAME": "workflow_dispatch", "REF_TYPE": "tag", "REF_NAME": "v1.2.3",
			"REF": "refs/tags/v1.2.3", "EVENT_SHA": commit, "REQUESTED_VERSION": "v9.9.9",
		},
		"dispatch wrong commit": {
			"EVENT_NAME": "workflow_dispatch", "REF_TYPE": "tag", "REF_NAME": "v1.2.3",
			"REF": "refs/tags/v1.2.3", "EVENT_SHA": strings.Repeat("0", 40), "REQUESTED_VERSION": "v1.2.3",
		},
		"push branch ref": {
			"EVENT_NAME": "push", "REF_TYPE": "branch", "REF_NAME": "main",
			"REF": "refs/heads/main", "EVENT_SHA": commit, "REQUESTED_VERSION": "",
		},
		"push wrong commit": {
			"EVENT_NAME": "push", "REF_TYPE": "tag", "REF_NAME": "v1.2.3",
			"REF": "refs/tags/v1.2.3", "EVENT_SHA": strings.Repeat("f", 40), "REQUESTED_VERSION": "",
		},
		"reserved tag": {
			"EVENT_NAME": "workflow_dispatch", "REF_TYPE": "tag", "REF_NAME": "latest",
			"REF": "refs/tags/latest", "EVENT_SHA": commit, "REQUESTED_VERSION": "latest",
		},
	}
	for name, env := range badCases {
		if out, err := runValidation(env); err == nil {
			t.Errorf("%s was accepted unexpectedly:\n%s", name, out)
		}
	}
}

// ---------------------------------------------------------------------------
// OCI layout fixture test: proves the workflow resolves explicit platform
// child digests, verifies built USER/ENTRYPOINT config, and feeds both
// platforms to Trivy/SBOM generation without using the raw OCI tar.
// ---------------------------------------------------------------------------
type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int               `json:"size"`
	Platform    map[string]string `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeBlob(t *testing.T, files map[string][]byte, data []byte) string {
	t.Helper()
	digest := "sha256:" + sha256Hex(data)
	files["blobs/sha256/"+sha256Hex(data)] = data
	return digest
}

func buildOCILayoutTar(t *testing.T, user string, entrypoint []string) ([]byte, string, map[string]string) {
	t.Helper()
	files := map[string][]byte{}
	platformDigests := map[string]string{}
	var manifests []ociDescriptor
	for _, arch := range []string{"amd64", "arm64"} {
		cfg := map[string]any{
			"architecture": arch,
			"os":           "linux",
			"config": map[string]any{
				"User":       user,
				"Entrypoint": entrypoint,
			},
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfgDigest := writeBlob(t, files, cfgBytes)
		manifest := map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.manifest.v1+json",
			"config": map[string]any{
				"mediaType": "application/vnd.oci.image.config.v1+json",
				"digest":    cfgDigest,
				"size":      len(cfgBytes),
			},
			"layers": []any{},
		}
		manifestBytes, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		md5sum := sha256Hex(manifestBytes)
		files["blobs/sha256/"+md5sum] = manifestBytes
		digest := "sha256:" + md5sum
		platformDigests[arch] = digest
		manifests = append(manifests, ociDescriptor{
			MediaType: "application/vnd.oci.image.manifest.v1+json",
			Digest:    digest,
			Size:      len(manifestBytes),
			Platform:  map[string]string{"os": "linux", "architecture": arch},
		})
	}
	indexBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests":     manifests,
	})
	if err != nil {
		t.Fatal(err)
	}
	indexDigest := writeBlob(t, files, indexBytes)
	files["oci-layout"] = []byte(`{"imageLayoutVersion":"1.0.0"}`)
	indexJSON, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []ociDescriptor{{
			MediaType:   "application/vnd.oci.image.index.v1+json",
			Digest:      indexDigest,
			Size:        len(indexBytes),
			Annotations: map[string]string{"org.opencontainers.image.ref.name": "1.2.3"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	files["index.json"] = indexJSON

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), indexDigest, platformDigests
}

func TestWorkflowScansEachPlatformDigestAndConfig(t *testing.T) {
	for _, tool := range []string{"jq", "tar", "sha256sum", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available: %v", tool, err)
		}
	}
	_, doc := parseReleaseWorkflow(t)
	buildSteps := jobSteps(t, jobMap(t, doc, "build-and-scan"), "build-and-scan")
	layoutScript := stepRunByID(t, buildSteps, "layout")
	trivyScript := stepRunByName(t, buildSteps, "Trivy CVE gate")

	runLayout := func(t *testing.T, dir, commit string, wantErr bool) (string, string, error) {
		t.Helper()
		cmd := exec.Command("bash", "-c", layoutScript)
		cmd.Dir = dir
		outFile := filepath.Join(t.TempDir(), "github-output")
		cmd.Env = append(os.Environ(),
			"PATH="+os.Getenv("PATH"),
			"GITHUB_OUTPUT="+outFile,
			"TARGET=cosi",
			"REPOSITORY=ghcr.io/rsnedigar-cell/cosi-driver-qumulo",
			"EXPECTED_USER=65532:65532",
			`EXPECTED_ENTRYPOINT=["/qumulo-csi-driver"]`,
			"BUILD_DIGEST="+commit,
		)
		out, err := cmd.CombinedOutput()
		outputs := ""
		if data, readErr := os.ReadFile(outFile); readErr == nil {
			outputs = string(data)
		}
		if wantErr && err == nil {
			t.Fatalf("layout step unexpectedly succeeded:\n%s", out)
		}
		if !wantErr && err != nil {
			t.Fatalf("layout step failed: %v\n%s", err, out)
		}
		return outputs, string(out), err
	}

	dir := t.TempDir()
	tarBytes, indexDigest, platformDigests := buildOCILayoutTar(t, "65532:65532", []string{"/qumulo-csi-driver"})
	if err := os.MkdirAll(filepath.Join(dir, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dist", "cosi-oci.tar"), tarBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	outputs, _, _ := runLayout(t, dir, indexDigest, false)
	if !strings.Contains(outputs, "index_digest="+indexDigest) {
		t.Errorf("layout output missing index digest: %s", outputs)
	}
	metaBytes, err := os.ReadFile(filepath.Join(dir, "dist", "cosi-metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		IndexDigest string `json:"index_digest"`
		Platforms   map[string]struct {
			Digest string `json:"digest"`
		} `json:"platforms"`
	}
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.IndexDigest != indexDigest {
		t.Errorf("metadata index digest = %q, want %q", meta.IndexDigest, indexDigest)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if meta.Platforms[arch].Digest != platformDigests[arch] {
			t.Errorf("metadata %s digest = %q, want %q", arch, meta.Platforms[arch].Digest, platformDigests[arch])
		}
		var idx struct {
			Manifests []ociDescriptor `json:"manifests"`
		}
		data, err := os.ReadFile(filepath.Join(dir, "dist", "cosi-oci-"+arch, "index.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &idx); err != nil {
			t.Fatal(err)
		}
		if len(idx.Manifests) != 1 || idx.Manifests[0].Digest != platformDigests[arch] {
			t.Errorf("%s platform layout selects %+v, want explicit digest %s", arch, idx.Manifests, platformDigests[arch])
		}
	}

	// Fake trivy records every invocation and writes a non-empty SBOM when
	// asked. The script must run scan+SBOM for each exact child digest.
	binDir := filepath.Join(dir, "fakebin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(dir, "trivy.log")
	trivyStub := "#!/usr/bin/env bash\nset -euo pipefail\n" +
		"printf '%s\\n' \"$*\" >> " + shellQuote(logFile) + "\n" +
		"prev=''\nfor arg in \"$@\"; do\n  if [ \"$prev\" = '--output' ]; then printf '{\"spdxVersion\":\"SPDX-2.3\"}\\n' > \"$arg\"; fi\n  prev=\"$arg\"\ndone\n"
	if err := os.WriteFile(filepath.Join(binDir, "trivy"), []byte(trivyStub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", trivyScript)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TARGET=cosi",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("trivy scan step failed: %v\n%s", err, out)
	}
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	invocations := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(invocations) != 4 {
		t.Fatalf("expected 4 Trivy invocations (scan+SBOM for 2 platforms), got %d:\n%s", len(invocations), logBytes)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		digest := platformDigests[arch]
		wantInput := "dist/cosi-oci-" + arch + "@" + digest
		scanSeen, sbomSeen := false, false
		for _, inv := range invocations {
			if !strings.Contains(inv, wantInput) {
				continue
			}
			if strings.Contains(inv, "--severity CRITICAL,HIGH") && strings.Contains(inv, "--exit-code 1") {
				scanSeen = true
			}
			if strings.Contains(inv, "spdx-json") {
				sbomSeen = true
			}
		}
		if !scanSeen || !sbomSeen {
			t.Errorf("%s digest %s missing scan/SBOM invocation (scan=%v sbom=%v):\n%s", arch, digest, scanSeen, sbomSeen, logBytes)
		}
		if data, err := os.ReadFile(filepath.Join(dir, "dist", "cosi-"+arch+".spdx.json")); err != nil || len(data) == 0 {
			t.Errorf("missing/empty SPDX SBOM for %s: %v", arch, err)
		}
	}
	for _, inv := range invocations {
		if strings.Contains(inv, "-oci.tar") {
			t.Errorf("Trivy was invoked on raw OCI tar: %s", inv)
		}
	}

	// Built config inspection must reject an effectively root image even when
	// the Dockerfile text claim is irrelevant: this inspects the OCI config.
	badDir := t.TempDir()
	badTar, badIndex, _ := buildOCILayoutTar(t, "0:0", []string{"/qumulo-csi-driver"})
	if err := os.MkdirAll(filepath.Join(badDir, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "dist", "cosi-oci.tar"), badTar, 0o600); err != nil {
		t.Fatal(err)
	}
	_, badOut, err := runLayout(t, badDir, badIndex, true)
	if err == nil || !strings.Contains(badOut, "effective USER") {
		t.Errorf("root image config was not rejected with effective USER error: %s", badOut)
	}

	badEPDir := t.TempDir()
	badEPTar, badEPIndex, _ := buildOCILayoutTar(t, "65532:65532", []string{"/bin/sh"})
	if err := os.MkdirAll(filepath.Join(badEPDir, "dist"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badEPDir, "dist", "cosi-oci.tar"), badEPTar, 0o600); err != nil {
		t.Fatal(err)
	}
	_, badEPOut, err := runLayout(t, badEPDir, badEPIndex, true)
	if err == nil || !strings.Contains(badEPOut, "effective ENTRYPOINT") {
		t.Errorf("entrypoint override config was not rejected: %s", badEPOut)
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ---------------------------------------------------------------------------
// Hygiene script functional tests against isolated fixture repositories.
// ---------------------------------------------------------------------------
func setupHygieneFixture(t *testing.T, dockerfile string) string {
	t.Helper()
	root := repoRoot(t)
	dir := t.TempDir()
	for _, rel := range []string{
		".github/CODEOWNERS",
		"docs/known-issues.md",
		"deploy/helm/cosi-driver-qumulo/values.yaml",
	} {
		data := readRepoFile(t, root, rel)
		dest := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	script := readRepoFile(t, root, "hack/verify-release-hygiene.sh")
	scriptPath := filepath.Join(dir, "hack", "verify-release-hygiene.sh")
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runHygieneScript(t *testing.T, dir string) (string, error) {
	t.Helper()
	script := filepath.Join(dir, "hack", "verify-release-hygiene.sh")
	cmd := exec.Command(script)
	cmd.Dir = dir
	env := []string{}
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "TRIVY_VERSION=") {
			continue
		}
		env = append(env, entry)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func writeFixtureFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHygieneScriptBlocksDockerfileAndSecretAndIPRegressions(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not available: %v", err)
	}
	root := repoRoot(t)
	baseDockerfile := readRepoFile(t, root, "Dockerfile")

	// Baseline fixture must pass.
	dir := setupHygieneFixture(t, baseDockerfile)
	if out, err := runHygieneScript(t, dir); err != nil {
		t.Fatalf("baseline hygiene fixture failed: %v\n%s", err, out)
	}

	// Effective final USER 0:0 must fail even though an earlier nonroot USER exists.
	rootDockerfile := strings.Replace(
		baseDockerfile,
		"ENTRYPOINT [\"/sbin/tini\", \"--\", \"/qumulo-csi-driver\"]\n",
		"ENTRYPOINT [\"/sbin/tini\", \"--\", \"/qumulo-csi-driver\"]\nUSER 0:0\n",
		1,
	)
	dir = setupHygieneFixture(t, rootDockerfile)
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "effective final USER") {
		t.Fatalf("effective root USER was not rejected (err=%v):\n%s", err, out)
	}

	// Effective final ENTRYPOINT override must fail.
	epDockerfile := strings.Replace(
		baseDockerfile,
		"ENTRYPOINT [\"/sbin/tini\", \"--\", \"/qumulo-csi-driver\"]\n",
		"ENTRYPOINT [\"/sbin/tini\", \"--\", \"/qumulo-csi-driver\"]\nENTRYPOINT [\"/bin/sh\"]\n",
		1,
	)
	dir = setupHygieneFixture(t, epDockerfile)
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "effective final ENTRYPOINT") {
		t.Fatalf("entrypoint override was not rejected (err=%v):\n%s", err, out)
	}

	// Unpinned FROM with digest text in a comment must fail.
	unpinnedDockerfile := strings.Replace(
		baseDockerfile,
		"FROM alpine:3.24.1@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b AS csi",
		"FROM alpine:3.24.1 AS csi # @sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b",
		1,
	)
	dir = setupHygieneFixture(t, unpinnedDockerfile)
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "FROM line is not digest-pinned") {
		t.Fatalf("commented digest on FROM was not rejected (err=%v):\n%s", err, out)
	}

	// Plain (unquoted) YAML credential assignment must fail.
	dir = setupHygieneFixture(t, baseDockerfile)
	writeFixtureFile(t, dir, "plain-secret.yaml", "credentials:\n  password: correcthorsebatterystaple123\n")
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "plaintext secret assignment") {
		t.Fatalf("plain YAML secret was not rejected (err=%v):\n%s", err, out)
	}

	// Plain YAML block scalar credential assignment must fail too.
	dir = setupHygieneFixture(t, baseDockerfile)
	writeFixtureFile(t, dir, "plain-block-secret.yaml", "credentials:\n  token: |\n    correcthorsebatterystaple123\n")
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "plaintext secret assignment") {
		t.Fatalf("plain YAML block scalar secret was not rejected (err=%v):\n%s", err, out)
	}

	// A pre-existing fixture allowance is token-specific: adding a new RFC1918
	// address to a legacy path must still fail.
	dir = setupHygieneFixture(t, baseDockerfile)
	writeFixtureFile(t, dir, ".github/workflows/ci.yaml", "env:\n  QUMULO_ALLOWED: 10.99.4.3\n")
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "disallowed internal IPv4") {
		t.Fatalf("new RFC1918 address in legacy path was not rejected (err=%v):\n%s", err, out)
	}

	// Kubernetes Secret stringData payload must fail.
	dir = setupHygieneFixture(t, baseDockerfile)
	writeFixtureFile(t, dir, "k8s-secret-string.yaml", strings.Join([]string{
		"apiVersion: v1",
		"kind: Secret",
		"metadata:",
		"  name: leaked",
		"stringData:",
		"  token: super-secret-token-value",
		"",
	}, "\n"))
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "Kubernetes Secret stringData") {
		t.Fatalf("Kubernetes Secret stringData payload was not rejected (err=%v):\n%s", err, out)
	}

	// Kubernetes Secret base64 data payload must fail.
	dir = setupHygieneFixture(t, baseDockerfile)
	writeFixtureFile(t, dir, "k8s-secret-data.yaml", strings.Join([]string{
		"apiVersion: v1",
		"kind: Secret",
		"metadata:",
		"  name: leaked",
		"data:",
		"  token: c3VwZXItc2VjcmV0LXRva2VuLXZhbHVl",
		"",
	}, "\n"))
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "Kubernetes Secret data") {
		t.Fatalf("Kubernetes Secret base64 payload was not rejected (err=%v):\n%s", err, out)
	}

	// RFC1918 (including 10/8 and 172.16/12) and IPv6 ULA addresses must fail.
	for name, body := range map[string]string{
		"ten-eight.yaml":   "network: 10.0.0.0/8\n",
		"one-seven-two":    "network: 172.16.5.0/24\n",
		"one-nine-two":     "host: 192.168.4.20\n",
		"ipv6-ula.yaml":    "network: fd12:3456:789a::1\n",
		"rfc1918-host.txt": "endpoint: 10.11.12.13\n",
	} {
		dir = setupHygieneFixture(t, baseDockerfile)
		writeFixtureFile(t, dir, name, body)
		if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "disallowed internal IPv") {
			t.Fatalf("internal address fixture %s was not rejected (err=%v):\n%s", name, err, out)
		}
	}

	// RFC 5737 documentation ranges remain allowed.
	dir = setupHygieneFixture(t, baseDockerfile)
	writeFixtureFile(t, dir, "rfc5737.yaml", "allowed:\n  - 192.0.2.0/24\n  - 198.51.100.0/24\n  - 203.0.113.0/24\n")
	if out, err := runHygieneScript(t, dir); err != nil {
		t.Fatalf("RFC 5737 fixture was rejected: %v\n%s", err, out)
	}

	// P2-C: generated, vendored, and binary-looking paths are not exemptions.
	// Split fixture tokens in this test's own source so the repository scan sees
	// them only when the isolated fixture materializes them.
	for name, tc := range map[string]struct {
		path string
		body string
		want string
	}{
		"generated address": {
			path: "generated/manifest.yaml",
			body: "endpoint: 10." + "240.17.3\n",
			want: "disallowed internal IPv4",
		},
		"vendored address": {
			path: "vendor/example.net/generated/config.txt",
			body: "endpoint=172." + "31.44.9\n",
			want: "disallowed internal IPv4",
		},
		"vendored Go test secret": {
			path: "vendor/example.net/generated/leak_test.go",
			body: "password = \"correcthorsebatterystaple123\"\n",
			want: "plaintext secret assignment",
		},
		"binary address": {
			path: "dist/controller.o",
			body: "\x00\x01binary\x00endpoint=192." + "168.240.17\x00",
			want: "disallowed internal IPv4",
		},
		"binary provider credential": {
			path: "dist/generated-secret.o",
			body: "\x00credential=" + "AK" + "IA" + "ABCDEFGHIJKLMNOP" + "\x00",
			want: "potential AWS access key",
		},
	} {
		dir = setupHygieneFixture(t, baseDockerfile)
		writeFixtureFile(t, dir, tc.path, tc.body)
		if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, tc.want) {
			t.Errorf("%s bypassed the hygiene gate (err=%v), want %q:\n%s", name, err, tc.want, out)
		}
	}

	// A filename containing a newline must still be enumerated via NUL paths.
	dir = setupHygieneFixture(t, baseDockerfile)
	writeFixtureFile(t, dir, "dir/weird\nname.yaml", "password: correcthorsebatterystaple123\n")
	if out, err := runHygieneScript(t, dir); err == nil || !strings.Contains(out, "plaintext secret assignment") {
		t.Fatalf("NUL-delimited unusual filename was not scanned (err=%v):\n%s", err, out)
	}

	// Read errors must fail instead of being swallowed.
	if os.Geteuid() != 0 {
		dir = setupHygieneFixture(t, baseDockerfile)
		unreadable := filepath.Join(dir, "unreadable.txt")
		if err := os.WriteFile(unreadable, []byte("data\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		out, err := runHygieneScript(t, dir)
		_ = os.Chmod(unreadable, 0o600)
		if err == nil || !strings.Contains(out, "not readable") {
			t.Fatalf("unreadable tracked file did not fail the gate (err=%v):\n%s", err, out)
		}
		// Ensure unreadable file removal works for TempDir cleanup.
		_ = os.Remove(unreadable)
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

func TestMakefileReleaseTargets(t *testing.T) {
	root := repoRoot(t)
	makefile := readRepoFile(t, root, "Makefile")

	for _, target := range []string{"build-doctor", "vulncheck", "helm-package-oci", "cve-scan", "release-verify", "handle-verify-pubkey"} {
		re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(target) + `:`)
		if !re.MatchString(makefile) {
			t.Errorf("Makefile missing target %q", target)
		}
	}
	if !regexp.MustCompile(`(?m)^build:.*build-doctor`).MatchString(makefile) {
		t.Error("Makefile build target must include build-doctor")
	}
	// make image must build all three targets and emit buildx metadata for
	// their exact digests; cve-scan depends on that build and scans all three.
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
		"--target cosi",
		"--target csi",
		"--target doctor",
		"--metadata-file",
		"IMAGE_METADATA_DIR",
		"cve-scan: image",
		`"cosi:$(IMAGE)"`,
		`"csi:$(IMAGE)"`,
		`"doctor:$(IMAGE)-doctor"`,
		`--print-handle-verify-pubkey`,
		`containerimage.digest`,
		`"$$repo@$$digest"`,
	} {
		if !strings.Contains(makefile, want) {
			t.Errorf("Makefile missing required fragment %q", want)
		}
	}
	if strings.Contains(makefile, `--ignore-unfixed=false $(IMAGE):$(TAG)`) {
		t.Error("cve-scan must scan digest references, not mutable tags")
	}
	if strings.Contains(makefile, `$(IMAGE)-csi`) {
		t.Error("Makefile must use the <IMAGE>:<TAG>-csi naming scheme, not a separate -csi repository")
	}
	buildCount := strings.Count(makefile, "docker buildx build --load --platform linux/amd64")
	if buildCount != 3 {
		t.Errorf("make image must build cosi, csi, and doctor (found %d buildx invocations)", buildCount)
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
	for _, want := range []string{
		"git ls-files", "-z",
		"ipaddress",
		"fc00::/7",
		"Kubernetes Secret",
		"TRIVY_VERSION",
		"SECRET_SCANNER_VERSION",
		"effective final USER",
		"effective final ENTRYPOINT",
	} {
		if !strings.Contains(string(content), want) {
			t.Errorf("hygiene script missing required safeguard %q", want)
		}
	}

	cmd := exec.Command(script)
	cmd.Dir = root
	// Ensure the real script does not inherit a TRIVY_VERSION that would
	// require a locally installed Trivy binary.
	env := []string{}
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "TRIVY_VERSION=") {
			continue
		}
		env = append(env, entry)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hack/verify-release-hygiene.sh failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "OK") {
		t.Errorf("script output missing OK: %s", out)
	}
}

func TestHelmPushCapturesStderrDigestAndSignsBeforeTagging(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	_, doc := parseReleaseWorkflow(t)
	helmJob := jobMap(t, doc, "helm-oci")
	steps := jobSteps(t, helmJob, "helm-oci")
	script := stepRunByName(t, steps, "Push staged chart")

	digest := "sha256:" + strings.Repeat("c", 64)
	newFixture := func(mode string) (string, string, string) {
		t.Helper()
		dir := t.TempDir()
		binDir := filepath.Join(dir, "fakebin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "dist"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "dist", "cosi-driver-qumulo-1.2.3.tgz"), []byte("chart"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeTool := func(name, body string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/usr/bin/env bash\nset -euo pipefail\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		eventLog := filepath.Join(dir, "events.log")
		stateFile := filepath.Join(dir, "tagged")
		writeTool("go", "printf '%s\\n' \"${FAKE_GOPATH}\"\n")
		writeTool("helm", `printf 'helm %s\n' "$*" >> "${FAKE_EVENT_LOG}"
if [[ "$1" == "push" ]]; then
  echo "Pushed: ghcr.io/testowner/charts-staging/cosi-driver-qumulo:1.2.3"
  case "${FAKE_HELM_MODE}" in
    ok) echo "Digest: ${FAKE_DIGEST}" >&2 ;;
    duplicate)
      echo "Digest: ${FAKE_DIGEST}" >&2
      echo "Digest: ${FAKE_DIGEST}" >&2
      ;;
    invalid) echo "Digest: not-a-digest" >&2 ;;
    missing) ;;
  esac
fi
`)
		writeTool("crane", `printf 'crane %s\n' "$*" >> "${FAKE_EVENT_LOG}"
if [[ "$1" == "digest" ]]; then
  ref="$2"
  if [[ "${ref}" == *"/charts/cosi-driver-qumulo:1.2.3" && ! -f "${FAKE_STATE}" ]]; then
    echo "MANIFEST_UNKNOWN" >&2
    exit 1
  fi
  printf '%s\n' "${FAKE_DIGEST}"
  exit 0
fi
if [[ "$1" == "copy" ]]; then
  exit 0
fi
if [[ "$1" == "tag" ]]; then
  touch "${FAKE_STATE}"
  exit 0
fi
exit 1
`)
		writeTool("cosign", `printf 'cosign %s\n' "$*" >> "${FAKE_EVENT_LOG}"
exit 0
`)
		return dir, eventLog, stateFile
	}

	dir, eventLog, _ := newFixture("ok")

	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"PATH="+filepath.Join(dir, "fakebin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"VERSION=1.2.3",
		"REPO_OWNER=TestOwner",
		"FAKE_GOPATH="+filepath.Join(dir, "gopath"),
		"FAKE_EVENT_LOG="+eventLog,
		"FAKE_STATE="+filepath.Join(dir, "tagged"),
		"FAKE_HELM_MODE=ok",
		"FAKE_DIGEST="+digest,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helm push step failed: %v\n%s", err, out)
	}
	events, err := os.ReadFile(eventLog)
	if err != nil {
		t.Fatal(err)
	}
	eventText := string(events)
	signNeedle := "cosign sign --yes ghcr.io/testowner/charts/cosi-driver-qumulo@" + digest
	tagNeedle := "crane tag ghcr.io/testowner/charts/cosi-driver-qumulo@" + digest + " 1.2.3"
	signIdx := strings.Index(eventText, signNeedle)
	tagIdx := strings.Index(eventText, tagNeedle)
	if signIdx < 0 || tagIdx < 0 {
		t.Fatalf("missing sign/tag events:\n%s", eventText)
	}
	if signIdx > tagIdx {
		t.Errorf("chart tag was exposed before signing:\n%s", eventText)
	}
	if !strings.Contains(eventText, "crane copy ghcr.io/testowner/charts-staging/cosi-driver-qumulo@"+digest+" ghcr.io/testowner/charts/cosi-driver-qumulo@"+digest) {
		t.Errorf("chart digest was not copied by digest into final repository:\n%s", eventText)
	}

	// Missing, duplicate, or malformed Helm digest output must fail closed.
	for _, mode := range []string{"missing", "duplicate", "invalid"} {
		badDir, badLog, _ := newFixture(mode)
		badCmd := exec.Command("bash", "-c", script)
		badCmd.Dir = badDir
		badCmd.Env = append(os.Environ(),
			"PATH="+filepath.Join(badDir, "fakebin")+string(os.PathListSeparator)+os.Getenv("PATH"),
			"VERSION=1.2.3",
			"REPO_OWNER=TestOwner",
			"FAKE_GOPATH="+filepath.Join(badDir, "gopath"),
			"FAKE_EVENT_LOG="+badLog,
			"FAKE_STATE="+filepath.Join(badDir, "tagged"),
			"FAKE_HELM_MODE="+mode,
			"FAKE_DIGEST="+digest,
		)
		badOut, err := badCmd.CombinedOutput()
		if err == nil {
			t.Errorf("helm mode %s unexpectedly succeeded:\n%s", mode, badOut)
		}
	}
}
