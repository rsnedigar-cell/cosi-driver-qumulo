package releasehygiene_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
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
	if !strings.Contains(rules, "{{- if .Values.metrics.showback.enabled }}") {
		t.Error("prometheusrule.yaml must gate quota alerts on metrics.showback.enabled")
	}
	dashboard := readRepoFile(t, root, "deploy/helm/cosi-driver-qumulo/templates/grafana-dashboard-configmap.yaml")
	if !strings.Contains(dashboard, "{{- if .Values.metrics.showback.enabled }}") ||
		!strings.Contains(dashboard, "Namespace Quota Utilization") {
		t.Error("grafana dashboard must gate the namespace-quota panel on metrics.showback.enabled")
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
		"unmount ladder is library-only",
		"zero-copy snapshot volumes are library-only",
	} {
		if !strings.Contains(lowerKnown, want) {
			t.Errorf("docs/known-issues.md missing %q", want)
		}
	}
	if strings.Contains(strings.ToLower(known), "uses an escalating unmount ladder.** `nodeunpublishvolume`\n  runs normal") {
		t.Error("docs/known-issues.md still claims the unmount ladder is active")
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
