package releasehygiene_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"gopkg.in/yaml.v3"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
)

func readYAMLMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out map[string]any
	if err := yaml.Unmarshal(data, &out); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return out
}

func mapField(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("field %q is %T, want mapping", key, m[key])
	}
	return v
}

func sliceField(t *testing.T, m map[string]any, key string) []any {
	t.Helper()
	v, ok := m[key].([]any)
	if !ok {
		t.Fatalf("field %q is %T, want sequence", key, m[key])
	}
	return v
}

// csiWorkload names one CSI workload of the chart and the driver container in it.
type csiWorkload struct{ mode, kind, container string }

var csiWorkloads = []csiWorkload{
	{"controller", "Deployment", "qumulo-csi-controller"},
	{"node", "DaemonSet", "qumulo-csi-node"},
}

func (w csiWorkload) find(t *testing.T, objects []map[string]any) (workload, container map[string]any) {
	t.Helper()
	for _, object := range objectsOfKind(objects, w.kind) {
		for _, raw := range sliceField(t, podSpec(t, object), "containers") {
			if c := raw.(map[string]any); c["name"] == w.container {
				return object, c
			}
		}
	}
	t.Fatalf("render has no %s with container %s", w.kind, w.container)
	return nil, nil
}

func podSpec(t *testing.T, workload map[string]any) map[string]any {
	t.Helper()
	return mapField(t, mapField(t, mapField(t, workload, "spec"), "template"), "spec")
}

func objectsOfKind(objects []map[string]any, kind string) []map[string]any {
	var found []map[string]any
	for _, object := range objects {
		if object["kind"] == kind {
			found = append(found, object)
		}
	}
	return found
}

// literalEnv returns the environment entries that carry their own value.
func literalEnv(t *testing.T, container map[string]any) map[string]string {
	t.Helper()
	env := map[string]string{}
	for _, raw := range sliceField(t, container, "env") {
		entry := raw.(map[string]any)
		if value, ok := entry["value"]; ok {
			env[fmt.Sprint(entry["name"])] = fmt.Sprint(value)
		}
	}
	return env
}

// renderCSIChart renders the chart with a minimal CSI installation plus extra
// arguments. The error of a failed render carries helm's message.
func renderCSIChart(t *testing.T, extra ...string) (string, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm unavailable; render checks skipped")
	}
	cmd := exec.Command(helm, append([]string{
		"template", "contract", filepath.Join(repoRoot(t), "deploy/helm/cosi-driver-qumulo"), "--namespace", "qumulo-cosi",
		"--set", "qumulo.endpoint=qumulo.example.com",
		"--set", "csi.enabled=true",
		"--set-string", "csi.allowedNetworks[0]=192.0.2.0/24",
		"--set", "csi.storageClasses.smb.credentialsSecret=qumulo-smb-credentials",
	}, extra...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("helm template: %w\n%s", err, stderr.String())
	}
	return stdout.String(), nil
}

func renderCSIObjects(t *testing.T, extra ...string) []map[string]any {
	t.Helper()
	rendered, err := renderCSIChart(t, extra...)
	if err != nil {
		t.Fatal(err)
	}
	var objects []map[string]any
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var object map[string]any
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			return objects
		} else if err != nil {
			t.Fatalf("decode rendered chart: %v", err)
		}
		if object != nil {
			objects = append(objects, object)
		}
	}
}

// mountedConfigMapFile follows a path inside a container to the rendered
// ConfigMap key that kubelet would place there.
func mountedConfigMapFile(t *testing.T, objects []map[string]any, workload, container map[string]any, file string) string {
	t.Helper()
	for _, rawMount := range sliceField(t, container, "volumeMounts") {
		mount := rawMount.(map[string]any)
		if mount["mountPath"] != path.Dir(file) {
			continue
		}
		if mount["readOnly"] != true {
			t.Errorf("%v must mount %s read-only", container["name"], file)
		}
		for _, rawVolume := range sliceField(t, podSpec(t, workload), "volumes") {
			volume := rawVolume.(map[string]any)
			if volume["name"] != mount["name"] {
				continue
			}
			name := mapField(t, volume, "configMap")["name"]
			for _, object := range objectsOfKind(objects, "ConfigMap") {
				if mapField(t, object, "metadata")["name"] != name {
					continue
				}
				if content, ok := mapField(t, object, "data")[path.Base(file)].(string); ok {
					return content
				}
			}
		}
	}
	t.Fatalf("%v: no rendered ConfigMap key is mounted at %s", container["name"], file)
	return ""
}

// renderedDriverConfig loads the configuration of one rendered workload from
// its arguments, environment and mounted registry, and applies the validation
// that the binary runs before it serves. A failure here is a pod that
// crash-loops. Call it in a subtest: it sets environment variables.
func renderedDriverConfig(t *testing.T, objects []map[string]any, w csiWorkload) csidriver.Config {
	t.Helper()
	workload, container := w.find(t, objects)
	env := literalEnv(t, container)
	for _, raw := range sliceField(t, container, "args") {
		flag, value, _ := strings.Cut(fmt.Sprint(raw), "=")
		switch flag {
		case "--mode":
			env["QUMULO_CSI_MODE"] = value
		case "--endpoint":
			env["QUMULO_ENDPOINT"] = value
		case "--data-server":
			env["QUMULO_DATA_SERVER"] = value
		case "--rest-port":
			env["QUMULO_REST_PORT"] = value
		case "--node-id":
			env["NODE_ID"] = "node-a"
		}
	}
	if file, ok := env["QUMULO_CSI_TRUSTED_ARRAYS_FILE"]; ok {
		local := filepath.Join(t.TempDir(), path.Base(file))
		if err := os.WriteFile(local, []byte(mountedConfigMapFile(t, objects, workload, container, file)), 0o600); err != nil {
			t.Fatal(err)
		}
		env["QUMULO_CSI_TRUSTED_ARRAYS_FILE"] = local
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	cfg := csidriver.ConfigFromEnv("test")
	if cfg.Mode != w.mode {
		t.Fatalf("%s runs in mode %q", w.container, cfg.Mode)
	}
	cfg.HandleKey = []byte("0123456789abcdef0123456789abcdef")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("%s refuses its rendered configuration: %v", w.container, err)
	}
	return cfg
}

func TestDeployCSIHandleVerificationContract(t *testing.T) {
	root := repoRoot(t)

	node := readYAMLMap(t, filepath.Join(root, "deploy/csi/base/node.yaml"))
	if node["kind"] != "DaemonSet" {
		t.Fatalf("deploy/csi/base/node.yaml kind = %v", node["kind"])
	}
	nodeSpec := mapField(t, mapField(t, mapField(t, node, "spec"), "template"), "spec")
	var nodeContainer map[string]any
	for _, raw := range sliceField(t, nodeSpec, "containers") {
		c := raw.(map[string]any)
		if c["name"] == "qumulo-csi-node" {
			nodeContainer = c
		}
	}
	if nodeContainer == nil {
		t.Fatal("node.yaml missing qumulo-csi-node container")
	}
	envFound := false
	for _, raw := range sliceField(t, nodeContainer, "env") {
		env := raw.(map[string]any)
		name := fmt.Sprint(env["name"])
		if name == "QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES" {
			t.Fatal("node.yaml must leave QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES unset")
		}
		if name == "QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE" {
			if got := fmt.Sprint(env["value"]); got != "/etc/qumulo/handle-verify-pubkey/pubkey" {
				t.Fatalf("QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE = %q", got)
			}
			envFound = true
		}
	}
	if !envFound {
		t.Fatal("node.yaml missing QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE")
	}
	if args, ok := nodeContainer["args"].([]any); ok {
		for _, arg := range args {
			if strings.Contains(fmt.Sprint(arg), "handle-key") {
				t.Fatalf("node.yaml must not pass a handle signing key arg: %v", arg)
			}
		}
	}
	mountFound := false
	for _, raw := range sliceField(t, nodeContainer, "volumeMounts") {
		mount := raw.(map[string]any)
		name := fmt.Sprint(mount["name"])
		if name == "handle-key" {
			t.Fatal("node.yaml must never mount the handle signing key")
		}
		if name == "handle-verify-pubkey" {
			if mount["mountPath"] != "/etc/qumulo/handle-verify-pubkey" || mount["readOnly"] != true {
				t.Fatalf("handle-verify-pubkey mount = %#v, want read-only /etc/qumulo/handle-verify-pubkey", mount)
			}
			mountFound = true
		}
	}
	if !mountFound {
		t.Fatal("node.yaml missing handle-verify-pubkey volumeMount")
	}
	volumeFound := false
	for _, raw := range sliceField(t, nodeSpec, "volumes") {
		volume := raw.(map[string]any)
		if volume["name"] == "handle-key" {
			t.Fatal("node.yaml must never declare the handle-key volume")
		}
		if volume["name"] != "handle-verify-pubkey" {
			continue
		}
		secret := mapField(t, volume, "secret")
		if secret["secretName"] != "qumulo-csi-handle-verify-pubkey" {
			t.Fatalf("handle-verify-pubkey secretName = %v", secret["secretName"])
		}
		if secret["optional"] == true {
			t.Fatal("qumulo-csi-handle-verify-pubkey secret must not be optional")
		}
		mode := fmt.Sprint(secret["defaultMode"])
		if mode != "288" && mode != "0440" {
			t.Fatalf("handle-verify-pubkey defaultMode = %s, want 0440 (288 decimal)", mode)
		}
		items := sliceField(t, secret, "items")
		if len(items) != 1 {
			t.Fatalf("handle-verify-pubkey items = %#v", items)
		}
		item := items[0].(map[string]any)
		if item["key"] != "pubkey" || item["path"] != "pubkey" {
			t.Fatalf("handle-verify-pubkey item = %#v", item)
		}
		volumeFound = true
	}
	if !volumeFound {
		t.Fatal("node.yaml missing non-optional handle-verify-pubkey Secret volume")
	}

	controller := readYAMLMap(t, filepath.Join(root, "deploy/csi/base/controller.yaml"))
	controllerSpec := mapField(t, mapField(t, mapField(t, controller, "spec"), "template"), "spec")
	controllerMountFound := false
	for _, raw := range sliceField(t, controllerSpec, "containers") {
		c := raw.(map[string]any)
		if c["name"] != "qumulo-csi-controller" {
			continue
		}
		for _, arg := range sliceField(t, c, "args") {
			if fmt.Sprint(arg) == "--handle-key-file=/etc/qumulo/handle-key/key" {
				controllerMountFound = true
			}
		}
	}
	if !controllerMountFound {
		t.Fatal("controller.yaml must pass --handle-key-file=/etc/qumulo/handle-key/key")
	}
	controllerVolumeFound := false
	for _, raw := range sliceField(t, controllerSpec, "volumes") {
		volume := raw.(map[string]any)
		if volume["name"] != "handle-key" {
			continue
		}
		secret := mapField(t, volume, "secret")
		if secret["secretName"] == "qumulo-csi-handle-key" {
			controllerVolumeFound = true
		}
	}
	if !controllerVolumeFound {
		t.Fatal("controller.yaml must mount Secret qumulo-csi-handle-key")
	}

	// Helm chart mirrors the same non-optional node pubkey contract and the
	// signing key stays controller-only.
	helmNode := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/templates/csi-node.yaml")
	for _, want := range []string{
		"QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE",
		"/etc/qumulo/handle-verify-pubkey/pubkey",
		"secretName: {{ .Values.csi.handleVerifyPubKeySecret }}",
		"defaultMode: 0440",
		"key: pubkey",
	} {
		if !strings.Contains(helmNode, want) {
			t.Errorf("Helm csi-node template missing %q", want)
		}
	}
	if strings.Contains(helmNode, "qumulo-csi-handle-key") || strings.Contains(helmNode, "handle-key-file") {
		t.Error("Helm csi-node template must never mount the signing key")
	}
	helmController := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/templates/csi-controller.yaml")
	for _, want := range []string{"--handle-key-file=/etc/qumulo/handle-key/key", "secretName: {{ .Values.csi.handleKeySecret }}"} {
		if !strings.Contains(helmController, want) {
			t.Errorf("Helm csi-controller template missing %q", want)
		}
	}
	values := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/values.yaml")
	if !strings.Contains(values, `handleVerifyPubKeySecret: "qumulo-csi-handle-verify-pubkey"`) {
		t.Error("Helm values must default csi.handleVerifyPubKeySecret to qumulo-csi-handle-verify-pubkey")
	}

	// The pubkey derivation procedure is documented for every install path.
	for _, rel := range []string{
		"docs/csi.md",
		"docs/install.md",
		"deploy/csi/README.md",
		"deploy/helm/cosi-driver-qumulo/README.md",
	} {
		text := readRepoFile(t, root, rel)
		for _, want := range []string{
			"--print-handle-verify-pubkey",
			"qumulo-csi-handle-verify-pubkey",
			"--from-file=pubkey",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing pubkey procedure fragment %q", rel, want)
			}
		}
	}
	csiDoc := readRepoFile(t, root, "docs/csi.md")
	if strings.Contains(csiDoc, "CSI controller and every CSI node") {
		t.Error("docs/csi.md still claims the handle signing key is mounted on every CSI node")
	}
	for _, want := range []string{
		"qumulo-csi-handle-verify-pubkey",
		"QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES",
		"fails closed",
		"handleVerifyPubKeySecret",
	} {
		if !strings.Contains(csiDoc, want) {
			t.Errorf("docs/csi.md missing node verification guidance %q", want)
		}
	}
}

func TestOpenShiftV1Contract(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{
		"deploy/openshift/crd-qumulodriver.yaml",
		"deploy/openshift/bundle/manifests/qumulo-cosi-csi-operator.clusterserviceversion.yaml",
		"deploy/openshift/bundle/metadata/annotations.yaml",
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(err) {
			t.Errorf("v1.0 must not ship OLM/CRD file %s (stat err=%v)", rel, err)
		}
	}

	scc := readYAMLMap(t, filepath.Join(root, "deploy/openshift/scc-csi-node.yaml"))
	profiles, ok := scc["seccompProfiles"].([]any)
	if !ok || len(profiles) != 1 || fmt.Sprint(profiles[0]) != "runtime/default" {
		t.Fatalf("SCC seccompProfiles = %#v, want [runtime/default]", scc["seccompProfiles"])
	}

	readme := readRepoFile(t, root, "deploy/openshift/README.md")
	lowerReadme := strings.ToLower(readme)
	for _, want := range []string{
		"no olm operator",
		"no `qumulodriver` crd",
		"helm",
		"kustomize",
		"restricted-v2",
		"podsecurity.omitfixedids",
		"qumulo-csi-node",
		"seccompprofiles: [runtime/default]",
		"openshift.io/sa.scc.uid-range",
		"openshift.io/sa.scc.supplemental-groups",
		"library code",
	} {
		if !strings.Contains(lowerReadme, want) {
			t.Errorf("deploy/openshift/README.md missing %q", want)
		}
	}
	if strings.Contains(readme, "Set `spec.selinuxContext`") || strings.Contains(readme, "operator-sdk bundle validate") {
		t.Error("deploy/openshift/README.md still advertises the removed CRD/selinuxContext or OLM bundle")
	}

	values := readYAMLMap(t, filepath.Join(root, "deploy/helm/cosi-driver-qumulo/values.yaml"))
	podSecurity := mapField(t, values, "podSecurity")
	if podSecurity["omitFixedIDs"] != false {
		t.Fatalf("podSecurity.omitFixedIDs default = %v, want false", podSecurity["omitFixedIDs"])
	}
	csi := mapField(t, values, "csi")
	csiOpenShift := mapField(t, csi, "openshift")
	if csiOpenShift["omitFixedIDs"] != false {
		t.Fatalf("csi.openshift.omitFixedIDs default = %v, want false", csiOpenShift["omitFixedIDs"])
	}
	helpers := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/templates/_helpers.tpl")
	if !strings.Contains(helpers, `define "cosi-driver-qumulo.omitFixedIDs"`) {
		t.Error("Helm _helpers.tpl missing omitFixedIDs helper")
	}
	for _, rel := range []string{
		"deploy/helm/cosi-driver-qumulo/templates/deployment.yaml",
		"deploy/helm/cosi-driver-qumulo/templates/csi-controller.yaml",
	} {
		text := readRepoFile(t, root, rel)
		if !strings.Contains(text, `include "cosi-driver-qumulo.omitFixedIDs" .`) {
			t.Errorf("%s does not gate fixed 65532 IDs on omitFixedIDs", rel)
		}
	}
	// Kustomize equivalents are documented and renderable patches.
	for _, rel := range []string{
		"deploy/openshift/kustomize/csi/kustomization.yaml",
		"deploy/openshift/kustomize/csi-snapshots/kustomization.yaml",
		"deploy/openshift/kustomize/cosi/kustomization.yaml",
	} {
		text := readRepoFile(t, root, rel)
		if !strings.Contains(text, "patch-omit-fixed-ids.json") {
			t.Errorf("%s missing fixed-ID patch", rel)
		}
		patch := readRepoFile(t, root, filepath.Join(filepath.Dir(rel), "patch-omit-fixed-ids.json"))
		if !strings.Contains(patch, `"op": "remove"`) || !strings.Contains(patch, "runAsUser") {
			t.Errorf("%s patch does not remove fixed runAsUser", rel)
		}
	}

	known := strings.ToLower(readRepoFile(t, root, "docs/known-issues.md"))
	for _, want := range []string{
		"no olm operator",
		"no `qumulodriver` crd",
		"restricted-v2",
		"podsecurity.omitfixedids",
		"qumulo-csi-node",
		"seccompprofiles: [runtime/default]",
		"spec.selinuxcontext",
	} {
		if !strings.Contains(known, want) {
			t.Errorf("docs/known-issues.md missing OpenShift reconciliation topic %q", want)
		}
	}
}

func TestReleaseWorkflowHardeningContract(t *testing.T) {
	root := repoRoot(t)
	rawCI := readRepoFile(t, root, ".github/workflows/ci.yaml")
	var ci map[string]any
	if err := yaml.Unmarshal([]byte(rawCI), &ci); err != nil {
		t.Fatalf("parse ci.yaml: %v", err)
	}
	on := mapField(t, ci, "on")
	push := mapField(t, on, "push")
	if _, hasTags := push["tags"]; hasTags {
		t.Error("ci.yaml must not trigger on tag refs")
	}
	jobs := mapField(t, ci, "jobs")
	imageJob := mapField(t, jobs, "image")
	imageIf := fmt.Sprint(imageJob["if"])
	for _, want := range []string{"github.ref_type != 'tag'", "!startsWith(github.ref, 'refs/tags/')"} {
		if !strings.Contains(imageIf, want) {
			t.Errorf("ci.yaml image job if %q missing tag exclusion %q", imageIf, want)
		}
	}

	_, doc := parseReleaseWorkflow(t)
	validateJob := jobMap(t, doc, "validate-tag")
	validateSteps := jobSteps(t, validateJob, "validate-tag")
	alignment := stepRunByName(t, validateSteps, "Verify release version alignment")
	for _, want := range []string{
		"Chart.yaml",
		"values.yaml",
		"deploy/kustomize/kustomization.yaml",
		"deploy/csi/base/kustomization.yaml",
		"${version}-csi",
		"Makefile",
		"cmd/qumulo-cosi-driver/main.go",
		"cmd/qumulo-csi-driver/main.go",
	} {
		if !strings.Contains(alignment, want) {
			t.Errorf("validate-tag version alignment missing %q", want)
		}
	}

	testJob := jobMap(t, doc, "test")
	testSteps := jobSteps(t, testJob, "test")
	testText := ""
	for _, step := range testSteps {
		if run, ok := step["run"].(string); ok {
			testText += run + "\n"
		}
		for _, key := range []string{"uses", "with"} {
			if step[key] != nil {
				testText += fmt.Sprint(step[key]) + "\n"
			}
		}
	}
	for _, want := range []string{
		"go vet ./...",
		"go test -race -count=1 ./...",
		"./test/simulator/...",
		"refs/tags/${{ needs.validate-tag.outputs.tag }}",
		"EXPECTED_COMMIT",
		"./hack/verify-deploy-topology.sh",
	} {
		if !strings.Contains(testText, want) {
			t.Errorf("release test job missing %q", want)
		}
	}
	if !containsNeeds(t, jobMap(t, doc, "build-and-scan")["needs"], "test") {
		t.Error("build-and-scan must depend on the release test job")
	}

	promoteSteps := jobSteps(t, jobMap(t, doc, "promote-image"), "promote-image")
	promoteRun := stepRunByID(t, promoteSteps, "promote")
	for _, want := range []string{
		`cosi) repo="${IMAGE}"; tag="${VERSION}" ;;`,
		`csi) repo="${IMAGE}"; tag="${VERSION}-csi" ;;`,
		`doctor) repo="${IMAGE_DOCTOR}"; tag="${VERSION}" ;;`,
	} {
		if !strings.Contains(promoteRun, want) {
			t.Errorf("promote-image missing CSI naming case %q", want)
		}
	}

	// Exercise the alignment step against an isolated fixture: aligned tree
	// passes; each individual drift fails with a diagnostic naming the file.
	tools := []string{"awk", "bash"}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable: %v", tool, err)
		}
	}
	baseFiles := map[string]string{
		"deploy/helm/cosi-driver-qumulo/Chart.yaml":  "apiVersion: v2\nversion: 1.0.0\nappVersion: \"1.0.0\"\n",
		"deploy/helm/cosi-driver-qumulo/values.yaml": "image:\n  tag: \"1.0.0\"\n",
		"deploy/kustomize/kustomization.yaml":        "images:\n  - name: x\n    newTag: \"1.0.0\"\n",
		"deploy/csi/base/kustomization.yaml":         "images:\n  - name: x\n    newTag: \"1.0.0-csi\"\n",
		"Makefile":                                   "TAG ?= 1.0.0\n",
		"cmd/qumulo-cosi-driver/main.go":             "package main\nvar version = \"1.0.0\"\n",
		"cmd/qumulo-csi-driver/main.go":              "package main\nvar version = \"1.0.0\"\n",
	}
	runAlignment := func(mutations map[string]string) (string, error) {
		dir := t.TempDir()
		files := make(map[string]string, len(baseFiles)+len(mutations))
		for k, v := range baseFiles {
			files[k] = v
		}
		for k, v := range mutations {
			files[k] = v
		}
		for rel, content := range files {
			path := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("bash", "-c", alignment)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "VERSION=1.0.0")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := runAlignment(nil); err != nil {
		t.Fatalf("aligned fixture rejected: %v\n%s", err, out)
	}
	cases := map[string]struct {
		mutation map[string]string
		want     string
	}{
		"chart":          {map[string]string{"deploy/helm/cosi-driver-qumulo/Chart.yaml": "apiVersion: v2\nversion: 1.0.1\nappVersion: \"1.0.0\"\n"}, "Chart.yaml version"},
		"values":         {map[string]string{"deploy/helm/cosi-driver-qumulo/values.yaml": "image:\n  tag: \"0.2.0\"\n"}, "values.yaml"},
		"cosi-kustomize": {map[string]string{"deploy/kustomize/kustomization.yaml": "images:\n  - name: x\n    newTag: \"1.0.1\"\n"}, "deploy/kustomize"},
		"csi-kustomize":  {map[string]string{"deploy/csi/base/kustomization.yaml": "images:\n  - name: x\n    newTag: \"1.0.0\"\n"}, "deploy/csi/base"},
		"makefile":       {map[string]string{"Makefile": "TAG ?= 1.0.1\n"}, "Makefile TAG"},
		"cosi-source":    {map[string]string{"cmd/qumulo-cosi-driver/main.go": "package main\nvar version = \"0.2.0\"\n"}, "cmd/qumulo-cosi-driver"},
		"csi-source":     {map[string]string{"cmd/qumulo-csi-driver/main.go": "package main\nvar version = \"0.2.0\"\n"}, "cmd/qumulo-csi-driver"},
	}
	for name, tc := range cases {
		out, err := runAlignment(tc.mutation)
		if err == nil {
			t.Errorf("alignment case %s unexpectedly passed:\n%s", name, out)
		} else if !strings.Contains(out, tc.want) {
			t.Errorf("alignment case %s error missing %q:\n%s", name, tc.want, out)
		}
	}
}

func TestEnterpriseHelmStateAndEnvironmentContract(t *testing.T) {
	root := repoRoot(t)
	chartRel := "deploy/helm/cosi-driver-qumulo"
	values := readYAMLMap(t, filepath.Join(root, chartRel, "values.yaml"))
	cosi := mapField(t, values, "cosi")
	for _, key := range []string{"requireGrantKey", "grpcReflection"} {
		if cosi[key] != false {
			t.Errorf("cosi.%s default = %v, want false", key, cosi[key])
		}
	}
	for _, key := range []string{"grantRotation", "grantSecretStore", "guardrails", "audit", "tracing"} {
		if enabled := mapField(t, cosi, key)["enabled"]; enabled != false {
			t.Errorf("cosi.%s.enabled default = %v, want false", key, enabled)
		}
	}
	if mapField(t, cosi, "persistence")["enabled"] != false {
		t.Error("cosi.persistence must be opt-in")
	}
	csi := mapField(t, values, "csi")
	enterprise := mapField(t, csi, "enterprise")
	for _, key := range []string{"journal", "dataset", "multiArray"} {
		if enabled := mapField(t, enterprise, key)["enabled"]; enabled != false {
			t.Errorf("csi.enterprise.%s.enabled default = %v, want false", key, enabled)
		}
	}
	if csi["storageCapacity"] != true {
		t.Errorf("csi.storageCapacity default = %v, want true with topology-aware capacity wiring", csi["storageCapacity"])
	}
	if got := sliceField(t, csi, "floatingIPs"); len(got) != 0 {
		t.Errorf("csi.floatingIPs default = %v, want empty", got)
	}
	if got := sliceField(t, mapField(t, enterprise, "multiArray"), "trustedArrays"); len(got) != 0 {
		t.Errorf("csi.enterprise.multiArray.trustedArrays default = %v, want empty", got)
	}
	if got := sliceField(t, csi, "handleVerificationKeySecrets"); len(got) != 0 {
		t.Errorf("csi.handleVerificationKeySecrets default = %v, want empty", got)
	}

	schemaBytes, err := os.ReadFile(filepath.Join(root, chartRel, "values.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		t.Fatalf("values.schema.json invalid: %v", err)
	}
	properties := mapField(t, schema, "properties")
	csiSchema := mapField(t, properties, "csi")
	csiProperties := mapField(t, csiSchema, "properties")
	for _, key := range []string{"floatingIPs", "enterprise", "tracing", "handleVerificationKeySecrets", "nextHandleKeySecret", "nextHandleKeyId"} {
		if _, ok := csiProperties[key]; !ok {
			t.Errorf("schema missing csi.%s", key)
		}
	}
	cosiProperties := mapField(t, mapField(t, properties, "cosi"), "properties")
	for _, key := range []string{"requireGrantKey", "grantRotation", "grantSecretStore", "guardrails", "audit", "tracing", "persistence"} {
		if _, ok := cosiProperties[key]; !ok {
			t.Errorf("schema missing cosi.%s", key)
		}
	}
	telemetryProperties := mapField(t, mapField(t, properties, "telemetry"), "properties")
	for _, key := range []string{"otlpEndpoint", "otlpTracesEndpoint", "otlpHeaders", "otlpTimeout", "serviceName"} {
		if _, ok := telemetryProperties[key]; !ok {
			t.Errorf("schema missing telemetry.%s", key)
		}
	}
	if strings.Contains(string(schemaBytes), "ReadOnlyMany") {
		t.Error("writable enterprise state PVCs must reject ReadOnlyMany")
	}

	controller := readRepoFile(t, root, chartRel+"/templates/csi-controller.yaml")
	for _, want := range []string{
		"QUMULO_CSI_JOURNAL_REMOTE_DIR",
		"QUMULO_CSI_ENABLE_JOURNAL",
		"QUMULO_CSI_ENABLE_DATASET",
		"QUMULO_CSI_ENABLE_MULTI_ARRAY",
		"QUMULO_CSI_HANDLE_VERIFICATION_KEY_FILES",
		"mountPath: /var/lib/qumulo-csi",
		"persistentVolumeClaim:",
		"type: Recreate",
		"requires csi.controller.replicaCount=1",
		"qumulo.policyIfMatchVerified=true",
	} {
		if !strings.Contains(controller, want) {
			t.Errorf("CSI controller template missing %q", want)
		}
	}
	node := readRepoFile(t, root, chartRel+"/templates/csi-node.yaml")
	for _, want := range []string{"QUMULO_CSI_FLOATING_IPS", "QUMULO_CSI_ENABLE_MULTI_ARRAY", "seLinuxOptions:"} {
		if !strings.Contains(node, want) {
			t.Errorf("CSI node template missing %q", want)
		}
	}
	deployment := readRepoFile(t, root, chartRel+"/templates/deployment.yaml")
	for _, want := range []string{
		"QUMULO_COSI_REQUIRE_GRANT_KEY",
		"QUMULO_COSI_GRANT_ROTATION_STATE_DIR",
		"QUMULO_COSI_GRANT_SECRET_FILE_DIR",
		"QUMULO_COSI_AUDIT_FILE",
		"QUMULO_COSI_ENABLE_GUARDRAILS",
		"cosi.persistence.enabled=true (a PVC); emptyDir is not permitted",
	} {
		if !strings.Contains(deployment, want) {
			t.Errorf("COSI Deployment template missing %q", want)
		}
	}
	helpers := readRepoFile(t, root, chartRel+"/templates/_helpers.tpl")
	for _, want := range []string{"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", `.Capabilities.APIVersions.Has "security.openshift.io/v1"`, ".Values.openshift.force"} {
		if !strings.Contains(helpers, want) {
			t.Errorf("Helm helpers missing %q", want)
		}
	}
	if driver := readRepoFile(t, root, chartRel+"/templates/csi-driver.yaml"); !strings.Contains(driver, "storageCapacity: {{ .Values.csi.storageCapacity }}") {
		t.Error("Helm CSIDriver storageCapacity is not configurable")
	}
	if rbac := readRepoFile(t, root, chartRel+"/templates/csi-rbac.yaml"); !strings.Contains(rbac, "csistoragecapacities") {
		t.Error("storageCapacity RBAC is missing csistoragecapacities")
	}
	if !strings.Contains(controller, "--enable-capacity") {
		t.Error("storageCapacity provisioner flag is missing")
	}
	baseDriver := readYAMLMap(t, filepath.Join(root, "deploy/csi/base/csidriver.yaml"))
	if mapField(t, baseDriver, "spec")["storageCapacity"] != true {
		t.Error("Kustomize CSIDriver storageCapacity must be true with topology-aware capacity wiring")
	}
	baseController := readRepoFile(t, root, "deploy/csi/base/controller.yaml")
	for _, want := range []string{"--enable-capacity=true", "mountPath: /var/lib/qumulo-csi"} {
		if !strings.Contains(baseController, want) {
			t.Errorf("Kustomize CSI controller missing %q", want)
		}
	}

	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Log("helm unavailable; static chart/schema contracts checked, render checks skipped")
		return
	}
	chart := filepath.Join(root, chartRel)
	render := func(extra ...string) (string, error) {
		t.Helper()
		args := []string{
			"template", "enterprise", chart, "--namespace", "qumulo-cosi",
			"--set", "qumulo.endpoint=qumulo.example.com",
			"--set", "csi.enabled=true",
			"--set-string", "csi.allowedNetworks[0]=192.0.2.0/24",
			"--set", "csi.storageClasses.smb.credentialsSecret=qumulo-smb-credentials",
		}
		args = append(args, extra...)
		cmd := exec.Command(helm, args...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	mustRender := func(extra ...string) string {
		t.Helper()
		out, err := render(extra...)
		if err != nil {
			t.Fatalf("helm template failed: %v\n%s", err, out)
		}
		return out
	}

	defaultRender := mustRender()
	for _, unwanted := range []string{
		"QUMULO_COSI_ENABLE_GRANT_ROTATION",
		"QUMULO_COSI_ENABLE_AUDIT",
		"QUMULO_COSI_REQUIRE_GRANT_KEY",
		"QUMULO_CSI_ENABLE_JOURNAL",
		"QUMULO_CSI_ENABLE_DATASET",
		"QUMULO_CSI_ENABLE_MULTI_ARRAY",
		"QUMULO_CSI_TRUSTED_ARRAYS_FILE",
		"trusted-arrays",
		"QUMULO_CSI_FLOATING_IPS",
		"QUMULO_CSI_ENABLE_SHOWBACK",
		"QUMULO_CSI_HANDLE_VERIFICATION_KEY_FILES",
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"QUMULO_LEADER_ELECTION_LEASE_DURATION",
		"kind: PersistentVolumeClaim",
	} {
		if strings.Contains(defaultRender, unwanted) {
			t.Errorf("default render unexpectedly contains %s", unwanted)
		}
	}
	for _, want := range []string{"storageCapacity: true", "--enable-capacity=true", "mountPath: /var/lib/qumulo-csi"} {
		if !strings.Contains(defaultRender, want) {
			t.Errorf("default render missing %s", want)
		}
	}

	localState := mustRender(
		"--set", "cosi.requireGrantKey=true",
		"--set", "cosi.grantRotation.enabled=true",
		"--set", "cosi.grantSecretStore.enabled=true",
		"--set", "cosi.guardrails.enabled=true",
		"--set", "cosi.audit.enabled=true",
		"--set", "cosi.persistence.enabled=true",
		"--set", "cosi.tracing.enabled=true",
		"--set", "cosi.tracing.exporter=otlp",
		"--set", "csi.enterprise.journal.enabled=true",
		"--set", "csi.enterprise.dataset.enabled=true",
		"--set", "csi.controller.persistence.enabled=true",
		"--set", "csi.controller.replicaCount=1",
		"--set-string", "csi.floatingIPs[0]=192.0.2.10",
		"--set", "csi.handleVerificationKeySecrets[0]=qumulo-old-handle-key",
		"--set", "csi.tracing.enabled=true",
		"--set", "csi.tracing.exporter=otlp",
		"--set", "telemetry.otlpEndpoint=http://otel.example.com:4318",
		"--set", "qumulo.rest.cache.enabled=true",
		"--set", "qumulo.rest.breaker.enabled=true",
		"--set", "qumulo.rest.admission.enabled=true",
	)
	for _, want := range []string{
		"QUMULO_COSI_REQUIRE_GRANT_KEY",
		"QUMULO_COSI_GRANT_ROTATION_STATE_DIR",
		"QUMULO_COSI_GRANT_SECRET_FILE_DIR",
		"QUMULO_COSI_AUDIT_FILE",
		"QUMULO_COSI_ENABLE_GUARDRAILS",
		"QUMULO_CSI_ENABLE_JOURNAL",
		"QUMULO_CSI_ENABLE_DATASET",
		"QUMULO_CSI_FLOATING_IPS",
		"QUMULO_CSI_HANDLE_VERIFICATION_KEY_FILES",
		"/etc/qumulo/handle-verification-keys/0/key",
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"QUMULO_REST_ENABLE_CACHE",
		"QUMULO_REST_ENABLE_BREAKER",
		"QUMULO_REST_ENABLE_ADMISSION",
		"persistentVolumeClaim:",
		"type: Recreate",
	} {
		if !strings.Contains(localState, want) {
			t.Errorf("enterprise local-state render missing %s", want)
		}
	}
	if got := strings.Count(localState, "kind: PersistentVolumeClaim"); got != 2 {
		t.Errorf("enterprise local-state render PVC count = %d, want COSI plus CSI", got)
	}

	remoteHA := mustRender(
		"--set", "csi.enterprise.journal.enabled=true",
		"--set", "csi.enterprise.journal.remoteDir=/k8s-volumes/.qumulo-csi-journal",
		"--set", "qumulo.policyIfMatchVerified=true",
	)
	if !strings.Contains(remoteHA, "QUMULO_CSI_JOURNAL_REMOTE_DIR") || strings.Contains(remoteHA, "kind: PersistentVolumeClaim") {
		t.Error("remote-journal-only HA must not require a local state PVC")
	}

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"local journal ephemeral":        {[]string{"--set", "csi.enterprise.journal.enabled=true"}, "durable state"},
		"local dataset ephemeral":        {[]string{"--set", "csi.enterprise.dataset.enabled=true"}, "durable state"},
		"local PVC multi replica":        {[]string{"--set", "csi.controller.persistence.enabled=true"}, "replicaCount=1"},
		"dataset multi replica":          {[]string{"--set", "csi.enterprise.dataset.enabled=true", "--set", "csi.controller.persistence.enabled=true"}, "replicaCount=1"},
		"remote journal unverified":      {[]string{"--set", "csi.enterprise.journal.enabled=true", "--set", "csi.enterprise.journal.remoteDir=/k8s-volumes/.journal"}, "policyIfMatchVerified=true"},
		"multi array unverified handles": {[]string{"--set", "csi.enterprise.multiArray.enabled=true", "--set", "csi.allowUnverifiedNodeHandles=true"}, "cannot be combined"},
		"COSI grant ephemeral":           {[]string{"--set", "cosi.grantRotation.enabled=true"}, "durable state"},
		"COSI audit ephemeral":           {[]string{"--set", "cosi.audit.enabled=true"}, "durable state"},
		"OTLP missing endpoint":          {[]string{"--set", "cosi.tracing.enabled=true", "--set", "cosi.tracing.exporter=otlp"}, "otlpEndpoint"},
		"read only state":                {[]string{"--set", "csi.controller.persistence.enabled=true", "--set", "csi.controller.replicaCount=1", "--set", "csi.controller.persistence.accessModes[0]=ReadOnlyMany"}, ""},
	} {
		out, err := render(tc.args...)
		if err == nil || (tc.want != "" && !strings.Contains(out, tc.want)) {
			t.Errorf("%s render did not fail with %q (err=%v):\n%s", name, tc.want, err, out)
		}
	}

	openShift := mustRender("--api-versions", "security.openshift.io/v1")
	if strings.Contains(openShift, "runAsUser: 65532") || strings.Contains(openShift, "runAsGroup: 65532") || strings.Contains(openShift, "fsGroup: 65532") {
		t.Error("OpenShift API detection must omit fixed controller IDs for restricted-v2")
	}
	forcedOpenShift := mustRender("--set", "openshift.force=true")
	if strings.Contains(forcedOpenShift, "runAsUser: 65532") {
		t.Error("openshift.force=true must support offline restricted-v2 renders")
	}
}

// Both CSI workloads exit at startup in multi-array mode unless they get a
// registry they accept, so the check is what the driver makes of the render.
func TestHelmMultiArrayRegistryContract(t *testing.T) {
	values := filepath.Join(t.TempDir(), "multi-array.yaml")
	if err := os.WriteFile(values, []byte(`
csi:
  enterprise:
    multiArray:
      enabled: true
      trustedArrays:
        - arrayID: primary
          endpoint: qumulo.example.com
          dataServers: [qumulo-data.example.com]
          tenants: [team-a, team-b]
        - arrayID: second
          endpoint: qumulo-b.example.com
          restPort: "9443"
          dataServers: [198.51.100.20]
          tenants: [team-b]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []csidriver.TrustedArray{
		{ArrayID: "primary", Endpoint: "https://qumulo.example.com", RESTPort: "8000", DataServers: []string{"qumulo-data.example.com"}, Tenants: []string{"team-a", "team-b"}},
		{ArrayID: "second", Endpoint: "https://qumulo-b.example.com", RESTPort: "9443", DataServers: []string{"198.51.100.20"}, Tenants: []string{"team-b"}},
	}
	for _, snapshots := range []bool{false, true} {
		objects := renderCSIObjects(t, "-f", values, "--set", fmt.Sprintf("csi.snapshots.enabled=%t", snapshots))
		for _, w := range csiWorkloads {
			t.Run(fmt.Sprintf("%s snapshots=%t", w.mode, snapshots), func(t *testing.T) {
				cfg := renderedDriverConfig(t, objects, w)
				if !cfg.MultiArrayEnabled || !reflect.DeepEqual(cfg.TrustedArrays, want) {
					t.Errorf("enabled=%t registry=%+v, want %+v", cfg.MultiArrayEnabled, cfg.TrustedArrays, want)
				}
			})
		}
	}

	// The registry is read once, so both workloads must roll when it changes.
	checksums := func(extra ...string) (sums []string) {
		t.Helper()
		objects := renderCSIObjects(t, append([]string{"-f", values}, extra...)...)
		for _, w := range csiWorkloads {
			workload, _ := w.find(t, objects)
			metadata := mapField(t, mapField(t, mapField(t, workload, "spec"), "template"), "metadata")
			sums = append(sums, fmt.Sprint(mapField(t, metadata, "annotations")["checksum/trusted-arrays"]))
		}
		return sums
	}
	before, after := checksums(), checksums("--set", "csi.enterprise.multiArray.trustedArrays[1].tenants[0]=team-c")
	for i, w := range csiWorkloads {
		if len(before[i]) != 64 || before[i] == after[i] {
			t.Errorf("%s registry checksum %q -> %q, want a SHA-256 that follows the registry", w.container, before[i], after[i])
		}
	}

	// With several arrays a class has to name its own. Single-array classes must
	// not gain the parameter: Kubernetes would refuse to upgrade them.
	for name, tc := range map[string]struct {
		args []string
		want any
	}{
		"single-array": {nil, nil},
		"multi-array":  {[]string{"-f", values}, "qumulo.example.com"},
	} {
		classes := objectsOfKind(renderCSIObjects(t, tc.args...), "StorageClass")
		if len(classes) != 2 {
			t.Fatalf("%s render has %d StorageClasses, want NFS and SMB", name, len(classes))
		}
		for _, class := range classes {
			if got := mapField(t, class, "parameters")["endpoint"]; got != tc.want {
				t.Errorf("%s StorageClass %v endpoint = %v, want %v", name, mapField(t, class, "metadata")["name"], got, tc.want)
			}
		}
	}

	const noArrays = "requires at least one entry in csi.enterprise.multiArray.trustedArrays"
	enable := []string{"--set", "csi.enterprise.multiArray.enabled=true"}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no trusted arrays":                {enable, noArrays},
		"null trusted arrays":              {append(slices.Clone(enable), "--set", "csi.enterprise.multiArray.trustedArrays=null"), noArrays},
		"unverified node handles":          {[]string{"-f", values, "--set", "csi.allowUnverifiedNodeHandles=true"}, "cannot be combined with csi.allowUnverifiedNodeHandles"},
		"floating-IP pool":                 {[]string{"-f", values, "--set-string", "csi.floatingIPs[0]=192.0.2.10"}, "csi.floatingIPs requires single-array mode"},
		"snapshots with a wildcard tenant": {[]string{"-f", values, "--set", "csi.snapshots.enabled=true", "--set", "csi.enterprise.multiArray.trustedArrays[1].tenants[0]=*"}, `requires explicit tenants for trusted array "second"`},
		"array at qumulo.endpoint missing": {[]string{"-f", values, "--set", "qumulo.endpoint=other.example.com"}, "must include the array at qumulo.endpoint (other.example.com:8000)"},
		"unknown registry field":           {[]string{"-f", values, "--set", "csi.enterprise.multiArray.trustedArrays[0].username=svc"}, "username"},
		"duplicate array ID":               {[]string{"-f", values, "--set", "csi.enterprise.multiArray.trustedArrays[1].arrayID=primary"}, `more than one entry with arrayID "primary"`},
		"REST port above 65535":            {[]string{"-f", values, "--set-string", "csi.enterprise.multiArray.trustedArrays[1].restPort=99999"}, "restPort"},
		"REST port 65536":                  {[]string{"-f", values, "--set-string", "csi.enterprise.multiArray.trustedArrays[1].restPort=65536"}, "restPort"},
		"REST port 0":                      {[]string{"-f", values, "--set-string", "csi.enterprise.multiArray.trustedArrays[1].restPort=0"}, "restPort"},
		"negative REST port":               {[]string{"-f", values, "--set-string", "csi.enterprise.multiArray.trustedArrays[1].restPort=-1"}, "restPort"},
		"REST port in the endpoint":        {[]string{"-f", values, "--set", "csi.enterprise.multiArray.trustedArrays[1].endpoint=qumulo-b.example.com:99999"}, `entry "second" has REST port 99999`},
		"REST port 0 in the endpoint":      {[]string{"-f", values, "--set", "csi.enterprise.multiArray.trustedArrays[1].endpoint=qumulo-b.example.com:0"}, `entry "second" has REST port 0`},
		"process REST port above 65535":    {[]string{"--set-string", "qumulo.restPort=99999"}, "restPort"},
	} {
		if out, err := renderCSIChart(t, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: render error = %v, want %q\n%s", name, err, tc.want, out)
		}
	}
}

// trustedArraysValues writes a values file with one trusted array per REST
// address, given as endpoint and optional port. qumulo.endpoint is the first.
func trustedArraysValues(t *testing.T, addresses ...[2]string) []string {
	t.Helper()
	var arrays []map[string]any
	for i, address := range addresses {
		array := map[string]any{
			"arrayID": fmt.Sprintf("array-%d", i), "endpoint": address[0],
			"dataServers": []string{fmt.Sprintf("data-%d.example.com", i)}, "tenants": []string{"team-a"},
		}
		if address[1] != "" {
			array["restPort"] = address[1]
		}
		arrays = append(arrays, array)
	}
	qumulo := map[string]any{"endpoint": addresses[0][0]}
	if addresses[0][1] != "" {
		qumulo["restPort"] = addresses[0][1]
	}
	raw, err := json.Marshal(map[string]any{
		"qumulo": qumulo,
		"csi":    map[string]any{"enterprise": map[string]any{"multiArray": map[string]any{"enabled": true, "trustedArrays": arrays}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "arrays.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// renderCSIChart sets qumulo.endpoint itself, and --set beats a file.
	return []string{"-f", file, "--set", "qumulo.endpoint=" + addresses[0][0]}
}

// Two entries for one REST address are the same array under two IDs. The
// driver refuses them in any spelling, so the render has to as well.
func TestHelmMultiArrayDuplicateAuthority(t *testing.T) {
	first := [2]string{"qumulo.example.com", ""}
	for name, tc := range map[string][2][2]string{
		"same endpoint":        {first, {"qumulo.example.com", ""}},
		"explicit port":        {first, {"qumulo.example.com", "8000"}},
		"port in the endpoint": {first, {"qumulo.example.com:8000", "9443"}},
		"leading zero":         {first, {"qumulo.example.com:08000", ""}},
		"scheme and case":      {first, {"https://QUMULO.example.com/", ""}},
		"trailing dot":         {first, {"qumulo.example.com.", ""}},
		"IPv6 brackets":        {{"2001:db8::1", ""}, {"[2001:db8::1]:8000", ""}},
		"IPv6 spelling":        {{"2001:db8::1", ""}, {"https://[2001:DB8:0:0:0:0:0:0001]", ""}},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := renderCSIChart(t, trustedArraysValues(t, tc[0], tc[1])...)
			if err == nil || !strings.Contains(err.Error(), `entries "array-0" and "array-1" have the same REST address`) {
				t.Errorf("render error = %v\n%s", err, out)
			}
			// The chart and the driver have to agree.
			t.Setenv("QUMULO_ENDPOINT", tc[0][0])
			cfg := csidriver.ConfigFromEnv("test")
			cfg.HandleKey, cfg.MultiArrayEnabled = []byte("0123456789abcdef0123456789abcdef"), true
			for i, address := range tc {
				cfg.TrustedArrays = append(cfg.TrustedArrays, csidriver.TrustedArray{
					ArrayID: fmt.Sprintf("array-%d", i), Endpoint: address[0], RESTPort: address[1],
					DataServers: []string{"data.example.com"}, Tenants: []string{"team-a"},
				})
			}
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "is duplicated") {
				t.Errorf("driver validation = %v, want a duplicate authority", err)
			}
		})
	}
}

// A StorageClass has to select exactly one trusted array. The host is enough
// unless another array has the same host on a different REST port.
func TestHelmMultiArrayStorageClassAuthority(t *testing.T) {
	for name, tc := range map[string]struct {
		arrays [][2]string
		want   string
	}{
		"different hosts":         {[][2]string{{"qumulo.example.com", ""}, {"qumulo-b.example.com", ""}}, "qumulo.example.com"},
		"other host on same port": {[][2]string{{"qumulo.example.com", "9443"}, {"qumulo-b.example.com", "9443"}}, "qumulo.example.com"},
		"shared host":             {[][2]string{{"qumulo.example.com", ""}, {"qumulo.example.com", "9443"}}, "qumulo.example.com:8000"},
		"shared host on own port": {[][2]string{{"https://qumulo.example.com/", "9443"}, {"qumulo.example.com", "8000"}}, "qumulo.example.com:9443"},
		"port in the endpoint":    {[][2]string{{"qumulo.example.com:9443", ""}, {"qumulo.example.com", ""}}, "qumulo.example.com:9443"},
		"shared IPv6 address":     {[][2]string{{"2001:db8::1", ""}, {"2001:db8::1", "9443"}}, "[2001:db8::1]:8000"},
	} {
		t.Run(name, func(t *testing.T) {
			objects := renderCSIObjects(t, trustedArraysValues(t, tc.arrays...)...)
			var controller csidriver.Config
			for _, w := range csiWorkloads {
				cfg := renderedDriverConfig(t, objects, w)
				if w.mode == "controller" {
					controller = cfg
					controller.StateDir = "" // the directory exists only in the pod
				}
				if len(cfg.TrustedArrays) != len(tc.arrays) {
					t.Fatalf("%s trusts %+v, want %d arrays", w.container, cfg.TrustedArrays, len(tc.arrays))
				}
			}
			classes := objectsOfKind(objects, "StorageClass")
			if len(classes) != 2 {
				t.Fatalf("render has %d StorageClasses, want NFS and SMB", len(classes))
			}
			for _, class := range classes {
				endpoint := fmt.Sprint(mapField(t, class, "parameters")["endpoint"])
				if endpoint != tc.want {
					t.Errorf("StorageClass %v endpoint = %q, want %q", mapField(t, class, "metadata")["name"], endpoint, tc.want)
				}
				// The tenant is checked once an array is selected, so the refusal
				// names the array the driver picked for this class.
				params := map[string]string{"csi.storage.k8s.io/pvc/namespace": "unlisted"}
				for key, value := range mapField(t, class, "parameters") {
					params[key] = fmt.Sprint(value)
				}
				_, err := csidriver.New(controller, nil).CreateVolume(context.Background(), &csi.CreateVolumeRequest{
					Name: "pvc-1", Parameters: params, CapacityRange: &csi.CapacityRange{RequiredBytes: 1 << 30},
					VolumeCapabilities: []*csi.VolumeCapability{{
						AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}},
						AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
					}},
				})
				if err == nil || !strings.Contains(err.Error(), `not authorized for trusted array "array-0"`) {
					t.Errorf("endpoint %q: CreateVolume error = %v, want array-0 to be selected", endpoint, err)
				}
			}
		})
	}
}

// The controller signs a pool address into each volume handle and the node
// decides whether to mount it, so both need the pool and, for volumes older
// than the pool, the static data server.
func TestHelmFloatingIPPoolContract(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want []string
	}{
		"default": {nil, nil},
		"pool":    {[]string{"--set-string", "csi.floatingIPs={192.0.2.10,192.0.2.11}"}, []string{"192.0.2.10", "192.0.2.11"}},
		"IPv6":    {[]string{"--set-string", "csi.floatingIPs={192.0.2.10,2001:db8::a}"}, []string{"192.0.2.10", "2001:db8::a"}},
	} {
		objects := renderCSIObjects(t, append([]string{"--set", "csi.dataServer=qumulo-data.example.com"}, tc.args...)...)
		for _, w := range csiWorkloads {
			t.Run(name+" "+w.mode, func(t *testing.T) {
				cfg := renderedDriverConfig(t, objects, w)
				if !slices.Equal(cfg.FloatingIPs, tc.want) || cfg.DataServer != "qumulo-data.example.com" {
					t.Errorf("pool=%v data server=%q, want %v and qumulo-data.example.com", cfg.FloatingIPs, cfg.DataServer, tc.want)
				}
			})
		}
	}
}

// The driver refuses every pool entry that is not an IP address, so the render
// must agree with its parser.
func TestHelmFloatingIPsAreAddressLiterals(t *testing.T) {
	for _, value := range []string{
		"192.0.2.10", "198.51.100.255", "2001:db8::10", "2001:DB8:0:0:0:0:0:10", "2001:db8:1:2:3:4:5::",
		"::ffff:192.0.2.10", "2001:db8::192.0.2.10", "2001:db8:1:2:3:4:192.0.2.10",
		"floating.example.com", "cafe", "bad.cafe", "192.0.2", "192.0.2.256", "192.0.2.010", "192.0.2.10.1", "192.0.2.10:8000",
		"2001:db8", "2001:db8::1::2", "2001:db8:1:2:3:4:5:6:7", "2001:db8:1:2:3:4:5:6::", "2001:db8::12345", "2001:db8:::1", "[2001:db8::10]", "fe80::1%eth0",
	} {
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			want := net.ParseIP(value) != nil
			_, err := renderCSIChart(t, "--set-string", "csi.floatingIPs[0]="+value)
			if (err == nil) != want {
				t.Fatalf("render error = %v, want success=%t", err, want)
			}
			if err != nil && !strings.Contains(err.Error(), "floatingIPs") {
				t.Fatalf("render error does not name the setting: %v", err)
			}
		})
	}
}

// Snapshots may run on the default two replicas although each then has private
// fence records: the driver checks those against the array, which
// internal/csidriver/snapshot_fence_replica_test.go covers. The durable
// alternative the docs offer has to render as one replica on a PVC.
func TestHelmSnapshotFenceStateContract(t *testing.T) {
	for name, tc := range map[string]struct {
		args             []string
		replicas         int
		strategy, volume string
	}{
		"default": {nil, 2, "RollingUpdate", "emptyDir"},
		"durable": {[]string{"--set", "csi.controller.persistence.enabled=true", "--set", "csi.controller.replicaCount=1"}, 1, "Recreate", "persistentVolumeClaim"},
	} {
		objects := renderCSIObjects(t, append([]string{"--set", "csi.snapshots.enabled=true"}, tc.args...)...)
		workload, container := csiWorkloads[0].find(t, objects)
		spec := mapField(t, workload, "spec")
		strategy := "RollingUpdate"
		if declared, ok := spec["strategy"].(map[string]any); ok {
			strategy = fmt.Sprint(declared["type"])
		}
		if spec["replicas"] != tc.replicas || strategy != tc.strategy {
			t.Errorf("%s: replicas=%v strategy=%s, want %d and %s", name, spec["replicas"], strategy, tc.replicas, tc.strategy)
		}
		stateDir := literalEnv(t, container)["QUMULO_CSI_STATE_DIR"]
		var volumeName any
		for _, raw := range sliceField(t, container, "volumeMounts") {
			if mount := raw.(map[string]any); mount["mountPath"] == stateDir && mount["readOnly"] != true {
				volumeName = mount["name"]
			}
		}
		found := false
		for _, raw := range sliceField(t, podSpec(t, workload), "volumes") {
			if volume := raw.(map[string]any); volume["name"] == volumeName {
				_, found = volume[tc.volume]
			}
		}
		if !found {
			t.Errorf("%s: fence state directory %q is not a writable %s", name, stateDir, tc.volume)
		}
	}
}

func TestObservabilityChartContract(t *testing.T) {
	root := repoRoot(t)
	nodeTemplate := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/templates/csi-node.yaml")
	for _, want := range []string{
		"QUMULO_CSI_METRICS_ADDRESS",
		`printf ":%v" .Values.csi.node.metricsPort`,
		"containerPort: {{ .Values.csi.node.metricsPort }}",
		"name: metrics",
	} {
		if !strings.Contains(nodeTemplate, want) {
			t.Errorf("csi-node template missing node metrics wiring %q", want)
		}
	}
	serviceMonitor := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/templates/servicemonitor.yaml")
	if strings.Contains(serviceMonitor, "targetPort: {{ .Values.csi.node.metricsPort }}") {
		t.Error("node metrics Service must target the container port name, not a hard-coded number")
	}
	if !strings.Contains(serviceMonitor, "targetPort: metrics") {
		t.Error("node metrics Service must target port name metrics")
	}

	values := readYAMLMap(t, filepath.Join(root, "deploy/helm/cosi-driver-qumulo/values.yaml"))
	metrics := mapField(t, values, "metrics")
	showback := mapField(t, metrics, "showback")
	if showback["enabled"] != false {
		t.Fatalf("metrics.showback.enabled default = %v, want false", showback["enabled"])
	}
	schemaBytes, err := os.ReadFile(filepath.Join(root, "deploy/helm/cosi-driver-qumulo/values.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		t.Fatalf("values.schema.json invalid: %v", err)
	}
	metricsSchema := mapField(t, mapField(t, schema, "properties"), "metrics")
	if _, ok := mapField(t, metricsSchema, "properties")["showback"]; !ok {
		t.Error("values.schema.json missing metrics.showback")
	}

	rules := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/templates/prometheusrule.yaml")
	if !strings.Contains(rules, "{{- if and .Values.csi.enabled .Values.metrics.showback.enabled }}") {
		t.Error("prometheusrule.yaml must gate quota alerts on csi.enabled and metrics.showback.enabled")
	}
	dashboard := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/templates/grafana-dashboard-configmap.yaml")
	if !strings.Contains(dashboard, "{{- if and .Values.csi.enabled .Values.metrics.showback.enabled }}") ||
		!strings.Contains(dashboard, "Namespace Quota Utilization") {
		t.Error("grafana dashboard must gate the namespace-quota panel on csi.enabled and metrics.showback.enabled")
	}

	// When helm is available, verify the default render emits no showback
	// series and the explicitly enabled render keeps the quota series gated.
	if helm, err := exec.LookPath("helm"); err == nil {
		chart := filepath.Join(root, "deploy/helm/cosi-driver-qumulo")
		render := func(extra ...string) string {
			args := []string{
				"template", "obs", chart, "--namespace", "qumulo-cosi",
				"--set", "qumulo.endpoint=qumulo.example.com",
				"--set", "csi.enabled=true",
				"--set-string", "csi.allowedNetworks[0]=192.0.2.0/24",
				"--set", "csi.storageClasses.smb.credentialsSecret=qumulo-smb-credentials",
				"--set", "metrics.serviceMonitor.enabled=true",
				"--set", "metrics.prometheusRule.enabled=true",
			}
			args = append(args, extra...)
			cmd := exec.Command(helm, args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			return string(out)
		}
		if rendered := render(); strings.Contains(rendered, "qumulo_namespace_") {
			t.Error("default observability render must not emit qumulo_namespace_* alerts/panels")
		}
		if rendered := render("--set", "metrics.showback.enabled=true"); !strings.Contains(rendered, "qumulo_namespace_used_bytes") {
			t.Error("metrics.showback.enabled=true render missing namespace quota series")
		}
		// The alerts and the panel are only useful if the CSI controller is told
		// to export the series, and if the scrape keeps the PVC namespace that
		// the queries group by.
		for _, enabled := range []bool{false, true} {
			objects := renderCSIObjects(t, "--set", "metrics.serviceMonitor.enabled=true", "--set", fmt.Sprintf("metrics.showback.enabled=%t", enabled))
			for _, w := range csiWorkloads {
				_, container := w.find(t, objects)
				value, set := literalEnv(t, container)["QUMULO_CSI_ENABLE_SHOWBACK"]
				if want := enabled && w.mode == "controller"; set != want || (set && value != "true") {
					t.Errorf("showback=%t: %s QUMULO_CSI_ENABLE_SHOWBACK = %q (set=%t), want set=%t", enabled, w.container, value, set, want)
				}
			}
			for _, monitor := range objectsOfKind(objects, "ServiceMonitor") {
				labels := mapField(t, mapField(t, mapField(t, monitor, "spec"), "selector"), "matchLabels")
				endpoint := sliceField(t, mapField(t, monitor, "spec"), "endpoints")[0].(map[string]any)
				want := enabled && labels["app.kubernetes.io/component"] == "csi-controller"
				if got := endpoint["honorLabels"] == true; got != want {
					t.Errorf("showback=%t: ServiceMonitor %v honorLabels = %t, want %t", enabled, mapField(t, monitor, "metadata")["name"], got, want)
				}
			}
		}
		// The CSI controller is the only collector. Without it showback renders
		// nothing, and what is left of the dashboard is still valid JSON.
		for _, csiEnabled := range []bool{false, true} {
			objects := renderCSIObjects(t, "--set", fmt.Sprintf("csi.enabled=%t", csiEnabled),
				"--set", "metrics.showback.enabled=true", "--set", "metrics.serviceMonitor.enabled=true",
				"--set", "metrics.prometheusRule.enabled=true", "--set", "metrics.grafanaDashboard.enabled=true")
			dashboards := 0
			for _, configMap := range objectsOfKind(objects, "ConfigMap") {
				data, _ := configMap["data"].(map[string]any)
				for name, content := range data {
					if !strings.HasSuffix(name, "-dashboard.json") {
						continue
					}
					dashboards++
					if !json.Valid([]byte(fmt.Sprint(content))) {
						t.Errorf("csi.enabled=%t: dashboard is not valid JSON", csiEnabled)
					}
				}
			}
			if rules := objectsOfKind(objects, "PrometheusRule"); dashboards != 1 || len(rules) != 1 {
				t.Errorf("csi.enabled=%t: %d dashboards and %d PrometheusRules, want one each", csiEnabled, dashboards, len(rules))
			}
			for _, object := range objects {
				raw, err := yaml.Marshal(object)
				if err != nil {
					t.Fatal(err)
				}
				showback := strings.Contains(string(raw), "qumulo_namespace_") || strings.Contains(string(raw), "honorLabels") || strings.Contains(string(raw), "QUMULO_CSI_ENABLE_SHOWBACK")
				if showback && !csiEnabled {
					t.Errorf("csi.enabled=false renders showback in %v %v", object["kind"], mapField(t, object, "metadata")["name"])
				}
				if kind := object["kind"]; csiEnabled && !showback && kind == "PrometheusRule" {
					t.Errorf("csi.enabled=true renders no showback in %v", kind)
				}
			}
		}
		for _, rendered := range []string{render(), render("--set", "metrics.showback.enabled=true")} {
			if !strings.Contains(rendered, "QUMULO_CSI_METRICS_ADDRESS") || !strings.Contains(rendered, "containerPort: 9092") {
				t.Error("render missing CSI node metrics listener/port")
			}
		}
	}
}

func TestDocsTruthfulnessAndFeatureAvailability(t *testing.T) {
	root := repoRoot(t)
	status := readRepoFile(t, root, "docs/status.md")
	lowerStatus := strings.ToLower(status)
	for _, want := range []string{
		"release 1.0.0",
		"feature availability in v1.0",
		`expiration: ""`,
		"listsnapshots` is implemented and advertised",
		"library modules only",
		"fsgrouppolicy: none",
	} {
		if !strings.Contains(lowerStatus, strings.ToLower(want)) {
			t.Errorf("docs/status.md missing %q", want)
		}
	}
	if strings.Contains(status, "expiration: null") {
		t.Error("docs/status.md must not document expiration: null")
	}

	known := readRepoFile(t, root, "docs/known-issues.md")
	lowerKnown := strings.ToLower(known)
	for _, want := range []string{
		"feature availability in v1.0",
		"library modules only",
		"no olm operator",
		"shipped tenancy and secret posture",
		"one s3 access key per account without automatic rotation",
		"on the qumulo filesystem",
		"there are no durable per-file checkpoints in v1.0",
		"zero-copy snapshot volumes are library-only",
	} {
		if !strings.Contains(lowerKnown, want) {
			t.Errorf("docs/known-issues.md missing %q", want)
		}
	}
	// Shipped CSI behavior, compared without regard to case and line breaks.
	prose := func(rel string) string {
		return strings.Join(strings.Fields(strings.ToLower(readRepoFile(t, root, rel))), " ")
	}
	for rel, facts := range map[string][]string{
		"docs/status.md": {
			"a storageclass may set `provisioningmode: shared-subdir`",
			"runs `umount`, then `umount -f` if the target is still mounted, then `umount -l` only if one of those attempts timed out",
			"the snapshot fence refuses `deletevolume`",
			"multi-array mode, floating-ip selection, topology-aware capacity, namespace showback metrics",
			"disaster-recovery identity and failover (`dr_identity.go`, `dr_failover.go`). no rpc uses them",
		},
		"docs/known-issues.md": {
			"unmount escalates from normal to force to lazy",
			"a forced unmount can lose data",
			"### snapshot fence state",
			"run one replica with a pvc: `csi.controller.persistence.enabled=true` and `csi.controller.replicacount=1`",
		},
		"docs/csi.md": {
			"| `provisioningmode` | `per-volume` |",
			"disabling does not lift the guard",
			"set `csi.storagecapacity=false` yourself",
			"an unfiltered listing covers every trusted array",
		},
		"SECURITY.md": {
			"two **opt-in previews**, both off by default",
			"rotation runs only while the driver handles a grant call",
			"existing grants are not migrated",
		},
		"deploy/helm/cosi-driver-qumulo/values.yaml": {
			"qumulo_csi_enable_showback=true on the csi controller",
		},
	} {
		text := prose(rel)
		if strings.HasSuffix(rel, ".yaml") {
			text = strings.ReplaceAll(text, " # ", " ")
		}
		for _, fact := range facts {
			if !strings.Contains(text, fact) {
				t.Errorf("%s missing %q", rel, fact)
			}
		}
	}

	// Volume stats are a capability the node can state itself.
	node := csidriver.New(csidriver.Config{Mode: "node", NodeID: "node-a", StateDir: t.TempDir(), KubeletRoot: t.TempDir()}, nil)
	capabilities, err := node.NodeGetCapabilities(context.Background(), &csi.NodeGetCapabilitiesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	advertised := slices.ContainsFunc(capabilities.GetCapabilities(), func(c *csi.NodeServiceCapability) bool {
		return c.GetRpc().GetType() == csi.NodeServiceCapability_RPC_GET_VOLUME_STATS
	})
	if documented := strings.Contains(prose("docs/status.md"), "nodes advertise `get_volume_stats`"); documented != advertised {
		t.Errorf("GET_VOLUME_STATS: docs/status.md says %t, the node advertises %t", documented, advertised)
	}

	// Shipped features must not drift back into a library-only list, and no
	// preview list may promise disaster recovery.
	shipped := regexp.MustCompile(`shared[- ]subdir|shared exports|unmount ladder|volume[- _]stats|showback|fence manager`)
	libraryOnly := regexp.MustCompile(`library[- ](only|modules)`)
	disasterRecovery := regexp.MustCompile(`multi-array/dr|disaster`)
	stale := regexp.MustCompile("single (plain )?`umount`|not advertised/emitted|does not (register|emit)|no longer calls the snapshot apis")
	for _, rel := range []string{
		"README.md", "CHANGELOG.md", "docs/status.md", "docs/known-issues.md", "docs/csi.md",
		"deploy/helm/cosi-driver-qumulo/README.md", "deploy/helm/cosi-driver-qumulo/values.yaml",
	} {
		text := prose(rel)
		if match := stale.FindString(text); match != "" {
			t.Errorf("%s still says %q", rel, match)
		}
		for _, sentence := range strings.Split(text, ". ") {
			if match := shipped.FindString(sentence); match != "" && libraryOnly.MatchString(sentence) {
				t.Errorf("%s calls the shipped feature %q library-only: %s", rel, match, sentence)
			}
			if strings.Contains(sentence, "preview") && disasterRecovery.MatchString(sentence) {
				t.Errorf("%s lists disaster recovery as a preview: %s", rel, sentence)
			}
		}
	}
	_, unlinked, ok := strings.Cut(prose("docs/status.md"), "**present as library modules only")
	unlinked, _, _ = strings.Cut(unlinked, " ## ")
	if match := shipped.FindString(unlinked); !ok || match != "" {
		t.Errorf("docs/status.md library-only section: found=%t, lists the shipped feature %q", ok, match)
	}

	changelog := readRepoFile(t, root, "CHANGELOG.md")
	for _, want := range []string{
		"## 1.0.0",
		"Feature availability in v1.0",
		"ListSnapshots is implemented and advertised",
	} {
		if !strings.Contains(changelog, want) {
			t.Errorf("CHANGELOG.md missing %q", want)
		}
	}
	if strings.Contains(changelog, "ListSnapshots`\n  is not supported or advertised") {
		t.Error("CHANGELOG.md still claims ListSnapshots is not advertised")
	}

	security := readRepoFile(t, root, "SECURITY.md")
	if strings.Contains(security, "retried Grant rotates keys") {
		t.Error("SECURITY.md still claims a retried Grant rotates keys")
	}
	for _, want := range []string{
		"replays the saved encrypted record",
		"on the Qumulo filesystem",
		"one S3 access key per account without automatic rotation",
		"qumulo-csi-handle-verify-pubkey",
		"fsGroupPolicy: None",
		"sec=sys",
	} {
		if !strings.Contains(security, want) {
			t.Errorf("SECURITY.md missing posture statement %q", want)
		}
	}

	kindE2E := readRepoFile(t, root, "hack/kind-e2e.sh")
	for _, want := range []string{
		"ListSnapshots is implemented and advertised",
		`expiration: ""`,
		"cosi-driver-qumulo:1.0.0-csi",
	} {
		if !strings.Contains(kindE2E, want) {
			t.Errorf("hack/kind-e2e.sh missing updated doc check %q", want)
		}
	}
	if strings.Contains(kindE2E, `fail "docs/status.md must send expiration: null`) {
		t.Error("hack/kind-e2e.sh still requires expiration: null")
	}

	// Every workflow action reference must stay pinned by full commit SHA.
	usesRE := regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`)
	workflows, err := filepath.Glob(filepath.Join(root, ".github/workflows/*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, workflow := range workflows {
		data, err := os.ReadFile(workflow)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range usesRE.FindAllStringSubmatch(string(data), -1) {
			if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(m[1]) {
				t.Errorf("%s action reference is not SHA-pinned: %q", filepath.Base(workflow), m[1])
			}
		}
	}
}

func TestDeployTopologyScriptExists(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "hack/verify-deploy-topology.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("stat %s: %v", script, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatal("hack/verify-deploy-topology.sh must be executable")
	}
	content := readRepoFile(t, root, "hack/verify-deploy-topology.sh")
	for _, want := range []string{
		"helm template",
		"kubectl kustomize deploy/csi",
		"QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE",
		"qumulo-csi-handle-verify-pubkey",
		"qumulo-csi-handle-key",
		"QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("verify-deploy-topology.sh missing assertion %q", want)
		}
	}
	workflow := readRepoFile(t, root, ".github/workflows/deploy-smoke.yaml")
	if !strings.Contains(workflow, "./hack/verify-deploy-topology.sh") {
		t.Error("deploy-smoke workflow must call hack/verify-deploy-topology.sh")
	}
	hygiene := readRepoFile(t, root, "hack/verify-release-hygiene.sh")
	if !strings.Contains(hygiene, "verify-deploy-topology.sh") {
		t.Error("verify-release-hygiene.sh should invoke verify-deploy-topology.sh when tools are present")
	}

	// The Makefile target's self-contained derivation must produce the same
	// base64 Ed25519 public key as the shipped CLI/go derivation.
	helper := filepath.Join(root, "hack/derive-handle-verify-pubkey.sh")
	info, err = os.Stat(helper)
	if err != nil {
		t.Fatalf("stat %s: %v", helper, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatal("hack/derive-handle-verify-pubkey.sh must be executable")
	}
	for _, tool := range []string{"bash", "python3", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable for derivation test: %v", tool, err)
		}
	}
	keyFile := filepath.Join(t.TempDir(), "handle.key")
	if err := os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(helper, keyFile).CombinedOutput()
	if err != nil {
		t.Fatalf("derive helper failed: %v\n%s", err, out)
	}
	const wantPub = "HXuBSziDcFuuCo1xc/AXzFReZ4DvWXJKjNiaHMOp5PM="
	if got := strings.TrimSpace(string(out)); got != wantPub {
		t.Fatalf("derived pubkey = %q, want %q", got, wantPub)
	}
}
