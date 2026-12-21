package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
)

func setSwitchEnv(t *testing.T, kv map[string]string) {
	t.Helper()
	for _, key := range []string{
		config.EnvAllowUnconditionalPolicyWrites,
		config.EnvAllowTokenPasswordOverlap,
		config.EnvRequireDedicatedGrantKey,
		config.EnvCredentialsSecretName,
		config.EnvCredentialsSecretNamespace,
		config.EnvInsecureTLS,
		config.EnvEnableGRPCReflection,
		config.EnvLeaderElection,
		config.EnvLeaderElectionNamespace,
		config.EnvLeaderElectionLeaseName,
		config.EnvLeaderElectionIdentity,
		config.EnvLeaderElectionLeaseDuration,
		config.EnvLeaderElectionRenewDeadline,
		config.EnvLeaderElectionRetryPeriod,
		config.EnvEnableGrantRotation,
		config.EnvGrantRotationStateDir,
		config.EnvGrantRotationInterval,
		config.EnvGrantSecretFileDir,
		config.EnvEnableGuardrails,
		config.EnvGuardrailProfile,
		config.EnvEnableAudit,
		config.EnvAuditFile,
		config.EnvAuditSigningKeyFile,
		config.EnvEnableTracing,
		config.EnvTraceExporter,
		"POD_NAMESPACE",
		"POD_NAME",
		"HOSTNAME",
	} {
		t.Setenv(key, kv[key])
	}
}

// The env var names are the contract with the Helm chart and Kustomize base;
// they must reach the driver configuration unchanged.
func TestLoadConfigReadsPackagedEnv(t *testing.T) {
	setSwitchEnv(t, map[string]string{
		"QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES": "true",
		"QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP":      "true",
		"QUMULO_CREDENTIALS_SECRET_NAME":           "qumulo-cosi-creds",
		"QUMULO_CREDENTIALS_SECRET_NAMESPACE":      "qumulo-admin",
		"QUMULO_LEADER_ELECTION":                   "true",
		"QUMULO_LEADER_ELECTION_NAMESPACE":         "election-ns",
		"QUMULO_LEADER_ELECTION_LEASE_NAME":        "cosi-driver-qumulo-leader",
		"QUMULO_LEADER_ELECTION_IDENTITY":          "pod-0",
		"QUMULO_LEADER_ELECTION_LEASE_DURATION":    "20s",
		"QUMULO_LEADER_ELECTION_RENEW_DEADLINE":    "12s",
		"QUMULO_LEADER_ELECTION_RETRY_PERIOD":      "3s",
	})
	cfg, _, err := loadConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowUnconditionalPolicyWrites || !cfg.AllowTokenPasswordOverlap ||
		cfg.CredentialsSecretName != "qumulo-cosi-creds" || cfg.CredentialsSecretNamespace != "qumulo-admin" {
		t.Fatalf("packaged env not applied: %+v", cfg)
	}
	if !cfg.LeaderElectionEnabled || cfg.LeaderElectionNamespace != "election-ns" ||
		cfg.LeaderElectionLeaseName != "cosi-driver-qumulo-leader" || cfg.LeaderElectionIdentity != "pod-0" ||
		cfg.LeaseDuration.String() != "20s" || cfg.RenewDeadline.String() != "12s" || cfg.RetryPeriod.String() != "3s" {
		t.Fatalf("leader election env not applied: %+v", cfg)
	}
}

func TestLoadConfigReadsEnterpriseEnvAndFlags(t *testing.T) {
	setSwitchEnv(t, map[string]string{
		"QUMULO_COSI_ENABLE_GRANT_ROTATION":    "true",
		"QUMULO_COSI_GRANT_ROTATION_STATE_DIR": "/var/lib/cosi/rotation",
		"QUMULO_COSI_GRANT_ROTATION_INTERVAL":  "6h",
		"QUMULO_COSI_GRANT_SECRET_FILE_DIR":    "/var/lib/cosi/grants",
		"QUMULO_COSI_ENABLE_GUARDRAILS":        "true",
		"QUMULO_COSI_GUARDRAIL_PROFILE":        "hipaa",
		"QUMULO_COSI_ENABLE_AUDIT":             "true",
		"QUMULO_COSI_AUDIT_FILE":               "/var/log/cosi/audit.jsonl",
		"QUMULO_COSI_AUDIT_SIGNING_KEY_FILE":   "/etc/cosi/audit.key",
		"QUMULO_COSI_ENABLE_TRACING":           "true",
		"QUMULO_COSI_TRACE_EXPORTER":           "memory",
	})
	cfg, _, err := loadConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.EnableGrantRotation || cfg.GrantRotationStateDir != "/var/lib/cosi/rotation" ||
		cfg.GrantRotationInterval != 6*time.Hour ||
		cfg.GrantSecretFileDir != "/var/lib/cosi/grants" || !cfg.EnableGuardrails ||
		cfg.GuardrailProfile != "hipaa" || !cfg.EnableAudit ||
		cfg.AuditFile != "/var/log/cosi/audit.jsonl" || cfg.AuditSigningKeyFile != "/etc/cosi/audit.key" ||
		!cfg.EnableTracing || cfg.TraceExporter != "memory" {
		t.Fatalf("enterprise env not applied: %+v", cfg)
	}
	setSwitchEnv(t, nil)
	cfg, _, err = loadConfig([]string{
		"--enable-guardrails",
		"--guardrail-profile", "standard",
		"--enable-tracing",
		"--trace-exporter", "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.EnableGuardrails || cfg.GuardrailProfile != "standard" || !cfg.EnableTracing || cfg.TraceExporter != "none" {
		t.Fatalf("enterprise flags not applied: %+v", cfg)
	}
	setSwitchEnv(t, nil)
	if _, _, err := loadConfig([]string{"--enable-tracing", "--trace-exporter", "jaeger"}); !errors.Is(err, config.ErrInvalidDriverConfig) {
		t.Fatalf("invalid trace exporter flag must fail: %v", err)
	}
}

func TestLoadConfigDefaultsAreFailClosed(t *testing.T) {
	setSwitchEnv(t, nil)
	cfg, _, err := loadConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowUnconditionalPolicyWrites || cfg.AllowTokenPasswordOverlap || cfg.CredentialsSecretName != "" {
		t.Fatalf("opt-ins must default off: %+v", cfg)
	}
	if cfg.LeaderElectionEnabled {
		t.Fatalf("leader election must default off for CLI/local runs: %+v", cfg)
	}
	if cfg.LeaderElectionLeaseName != "cosi-driver-qumulo-leader" ||
		cfg.LeaseDuration.String() != "15s" || cfg.RenewDeadline.String() != "10s" || cfg.RetryPeriod.String() != "2s" {
		t.Fatalf("leader election defaults: %+v", cfg)
	}
}

func TestLoadConfigFlagsOverrideEnv(t *testing.T) {
	setSwitchEnv(t, map[string]string{
		"QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES": "true",
		"QUMULO_CREDENTIALS_SECRET_NAME":           "env-creds",
		"QUMULO_LEADER_ELECTION":                   "true",
		"QUMULO_LEADER_ELECTION_IDENTITY":          "env-pod",
	})
	cfg, verbosity, err := loadConfig([]string{
		"--allow-unconditional-policy-writes=false",
		"--allow-token-password-overlap",
		"--credentials-secret-name", " flag-creds ",
		"--credentials-secret-namespace", "ns-a",
		"--leader-election=false",
		"--leader-election-namespace", " flag-ns ",
		"--leader-election-lease-name", "flag-lease",
		"--leader-election-identity", " flag-pod ",
		"--leader-election-lease-duration", "30s",
		"--leader-election-renew-deadline", "15s",
		"--leader-election-retry-period", "4s",
		"-v", "2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowUnconditionalPolicyWrites || !cfg.AllowTokenPasswordOverlap || cfg.CredentialsSecretName != "flag-creds" || cfg.CredentialsSecretNamespace != "ns-a" || verbosity != 2 {
		t.Fatalf("flags not applied: %+v v=%d", cfg, verbosity)
	}
	if cfg.LeaderElectionEnabled || cfg.LeaderElectionNamespace != "flag-ns" || cfg.LeaderElectionLeaseName != "flag-lease" || cfg.LeaderElectionIdentity != "flag-pod" ||
		cfg.LeaseDuration.String() != "30s" || cfg.RenewDeadline.String() != "15s" || cfg.RetryPeriod.String() != "4s" {
		t.Fatalf("leader election flags not applied: %+v", cfg)
	}
}

func TestLoadConfigRejectsInvalidSwitches(t *testing.T) {
	setSwitchEnv(t, map[string]string{"QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES": "on"})
	if _, _, err := loadConfig(nil); !errors.Is(err, config.ErrInvalidDriverConfig) || !strings.Contains(err.Error(), config.EnvAllowUnconditionalPolicyWrites) {
		t.Fatalf("malformed opt-in must fail startup, got %v", err)
	}
	setSwitchEnv(t, nil)
	if _, _, err := loadConfig([]string{"--credentials-secret-name", "Bad_Name"}); !errors.Is(err, config.ErrInvalidDriverConfig) {
		t.Fatalf("invalid Secret name from a flag must fail startup, got %v", err)
	}
	if _, _, err := loadConfig([]string{"--no-such-flag"}); err == nil {
		t.Fatal("unknown flag must fail")
	}
}

func TestLoadConfigRejectsInvalidLeaderElection(t *testing.T) {
	setSwitchEnv(t, map[string]string{"QUMULO_LEADER_ELECTION": "on"})
	if _, _, err := loadConfig(nil); !errors.Is(err, config.ErrInvalidDriverConfig) || !strings.Contains(err.Error(), config.EnvLeaderElection) {
		t.Fatalf("malformed leader-election switch must fail startup, got %v", err)
	}
	setSwitchEnv(t, map[string]string{"QUMULO_LEADER_ELECTION_LEASE_DURATION": "soon"})
	if _, _, err := loadConfig(nil); !errors.Is(err, config.ErrInvalidDriverConfig) || !strings.Contains(err.Error(), config.EnvLeaderElectionLeaseDuration) {
		t.Fatalf("malformed lease duration must fail startup, got %v", err)
	}
	setSwitchEnv(t, nil)
	if _, _, err := loadConfig([]string{"--leader-election-lease-name", "Bad_Name"}); !errors.Is(err, config.ErrInvalidDriverConfig) {
		t.Fatalf("invalid Lease name from a flag must fail startup, got %v", err)
	}
	if _, _, err := loadConfig([]string{
		"--leader-election-lease-duration", "5s",
		"--leader-election-renew-deadline", "10s",
		"--leader-election-retry-period", "2s",
	}); !errors.Is(err, config.ErrInvalidDriverConfig) {
		t.Fatalf("lease <= renew from flags must fail startup, got %v", err)
	}
}

func TestParseLegacyBucketBindings(t *testing.T) {
	valid := []struct {
		value string
		want  map[string]string
	}{
		{value: "", want: map[string]string{}},
		{value: "  ", want: map[string]string{}},
		{value: "bc-photos.claim=bc-photos", want: map[string]string{"bc-photos.claim": "bc-photos"}},
		{value: " bc-a = legacy-a , bc-b=legacy-b ", want: map[string]string{"bc-a": "legacy-a", "bc-b": "legacy-b"}},
	}
	for _, tc := range valid {
		got, err := parseLegacyBucketBindings(tc.value)
		if err != nil {
			t.Fatalf("%q: %v", tc.value, err)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%q: got %v, want %v", tc.value, got, tc.want)
		}
		for k, want := range tc.want {
			if got[k] != want {
				t.Fatalf("%q: got %v, want %v", tc.value, got, tc.want)
			}
		}
	}
	invalid := []string{
		"bc-photos",
		"=bc-photos",
		"bc-photos=",
		"bc-photos=Bad_Name",
		"bc-photos=ab",
		"bc-photos=one-bucket,bc-photos=other-bucket",
	}
	for _, value := range invalid {
		if got, err := parseLegacyBucketBindings(value); err == nil {
			t.Fatalf("%q unexpectedly parsed as %v", value, got)
		}
	}
}

func TestApplyLegacyBucketBindingsInstallsOnDriver(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	d := driver.New(config.Driver{}, nil, log, driver.NewTestMetrics())
	if err := applyLegacyBucketBindings(d, "", log); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.LegacyBucketBindingFor("bc-photos.claim"); ok {
		t.Fatal("empty value installed a binding")
	}
	if err := applyLegacyBucketBindings(d, "bc-photos.claim=bc-photos", log); err != nil {
		t.Fatal(err)
	}
	binding, ok := d.LegacyBucketBindingFor("bc-photos.claim")
	if !ok || binding.BucketName != "bc-photos" || binding.LegacyBucketName() != "bc-photos" {
		t.Fatalf("binding = %+v ok=%v", binding, ok)
	}
	if err := applyLegacyBucketBindings(d, "bc-other=Bad_Name", log); err == nil {
		t.Fatal("invalid binding value must fail")
	}
	if _, ok := d.LegacyBucketBindingFor("bc-other"); ok {
		t.Fatal("failed apply installed a binding")
	}
	// The earlier good binding survives a later bad apply untouched.
	if _, ok := d.LegacyBucketBindingFor("bc-photos.claim"); !ok {
		t.Fatal("failed apply clobbered an existing binding")
	}
}

func testMainFreeAddr(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close()
	return addr
}

func testMainGet(url string) (int, string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

func testMainPoll(t *testing.T, url string, want int, wantBody string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, body, err := testMainGet(url)
		if err == nil && code == want && (wantBody == "" || strings.Contains(body, wantBody)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("poll %s: last code=%d body=%q err=%v, want %d containing %q", url, code, body, err, want, wantBody)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// serveWithLeaderElection must serve metrics/readiness on a standby
// (503 "not leader", no gRPC) and run the full server only on the leader.
func TestServeWithLeaderElection_StandbyThenLeader(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	baseCfg := func(grpcAddr, httpAddr string) config.Driver {
		return config.Driver{
			Address:                 "tcp://" + grpcAddr,
			MetricsAddress:          httpAddr,
			LeaderElectionEnabled:   true,
			LeaderElectionNamespace: "test-ns",
			LeaderElectionLeaseName: "cosi-driver-qumulo-leader",
			LeaderElectionIdentity:  "pod-under-test",
			LeaseDuration:           2 * time.Second,
			RenewDeadline:           1 * time.Second,
			RetryPeriod:             100 * time.Millisecond,
		}
	}
	orig := newKubernetesClient
	defer func() { newKubernetesClient = orig }()

	run := func(t *testing.T, client *fake.Clientset) (config.Driver, context.Context, context.CancelFunc, chan error, string, string) {
		t.Helper()
		newKubernetesClient = func(string) (kubernetes.Interface, error) { return client, nil }
		cfg := baseCfg(testMainFreeAddr(t), testMainFreeAddr(t))
		d := driver.New(cfg, nil, log, driver.NewTestMetrics())
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- serveWithLeaderElection(ctx, cancel, cfg, d, log) }()
		return cfg, ctx, cancel, done, cfg.Address, cfg.MetricsAddress
	}
	finish := func(t *testing.T, cancel context.CancelFunc, done chan error) {
		t.Helper()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("serveWithLeaderElection: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("serveWithLeaderElection did not return after cancel")
		}
	}

	t.Run("standby serves readyz 503 and no gRPC", func(t *testing.T) {
		client := fake.NewSimpleClientset()
		now := metav1.MicroTime{Time: time.Now()}
		holder := "other-pod"
		dur := int32(30)
		if _, err := client.CoordinationV1().Leases("test-ns").Create(context.Background(), &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: "cosi-driver-qumulo-leader", Namespace: "test-ns"},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &holder,
				LeaseDurationSeconds: &dur,
				AcquireTime:          &now,
				RenewTime:            &now,
			},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		_, _, cancel, done, grpcTCP, httpAddr := run(t, client)
		defer finish(t, cancel, done)

		testMainPoll(t, "http://"+httpAddr+"/readyz", http.StatusServiceUnavailable, "not leader")
		testMainPoll(t, "http://"+httpAddr+"/healthz", http.StatusOK, "ok")
		// The COSI gRPC server must not be listening on a standby.
		grpcAddr := strings.TrimPrefix(grpcTCP, "tcp://")
		conn, err := net.DialTimeout("tcp", grpcAddr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			t.Fatal("standby is listening on the COSI gRPC address")
		}
	})

	t.Run("leader serves readyz 200", func(t *testing.T) {
		client := fake.NewSimpleClientset()
		_, _, cancel, done, _, httpAddr := run(t, client)
		defer finish(t, cancel, done)
		testMainPoll(t, "http://"+httpAddr+"/readyz", http.StatusOK, "ok")
		testMainPoll(t, "http://"+httpAddr+"/healthz", http.StatusOK, "ok")
		testMainPoll(t, "http://"+httpAddr+"/metrics", http.StatusOK, "")
	})
}

// OnStartedLeading must install the Lease-scoped context on the driver (so
// cleanups tied to it cancel on Lease loss) and clear it when the leader
// server exits.
func TestServeWithLeaderElection_InstallsLeadershipContextOnDriver(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	client := fake.NewSimpleClientset()
	orig := newKubernetesClient
	defer func() { newKubernetesClient = orig }()
	newKubernetesClient = func(string) (kubernetes.Interface, error) { return client, nil }

	cfg := config.Driver{
		Address:                 "tcp://" + testMainFreeAddr(t),
		MetricsAddress:          testMainFreeAddr(t),
		LeaderElectionEnabled:   true,
		LeaderElectionNamespace: "test-ns",
		LeaderElectionLeaseName: "cosi-driver-qumulo-leader",
		LeaderElectionIdentity:  "pod-under-test",
		LeaseDuration:           2 * time.Second,
		RenewDeadline:           1 * time.Second,
		RetryPeriod:             100 * time.Millisecond,
	}
	d := driver.New(cfg, nil, log, driver.NewTestMetrics())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveWithLeaderElection(ctx, cancel, cfg, d, log) }()

	testMainPoll(t, "http://"+cfg.MetricsAddress+"/readyz", http.StatusOK, "ok")
	deadline := time.Now().Add(5 * time.Second)
	for d.LeadershipContext().Done() == nil {
		if time.Now().After(deadline) {
			t.Fatal("leader context was never installed on the driver")
		}
		time.Sleep(10 * time.Millisecond)
	}
	leaderCtx := d.LeadershipContext()
	if err := leaderCtx.Err(); err != nil {
		t.Fatalf("installed leadership context already cancelled: %v", err)
	}
	cleanup, cleanupCancel := d.CleanupContext(context.Background())
	defer cleanupCancel()
	if deadline, ok := cleanup.Deadline(); !ok {
		t.Fatal("leadership cleanup has no deadline")
	} else if remaining := time.Until(deadline); remaining <= 0 || remaining > 5*time.Second {
		t.Fatalf("leadership cleanup remaining = %s, want within (0, 5s]", remaining)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("serveWithLeaderElection did not return after cancel")
	}
	if d.LeadershipContext() != context.Background() {
		t.Fatal("leadership context was not cleared after the leader server exited")
	}
}

func TestLoadConfigRequireGrantKeyFlagAndEnv(t *testing.T) {
	setSwitchEnv(t, map[string]string{
		config.EnvRequireDedicatedGrantKey: "true",
	})
	cfg, _, err := loadConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.RequireDedicatedGrantKey {
		t.Fatal("strict grant key env not applied")
	}
	cfg, _, err = loadConfig([]string{"--require-grant-key=false"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RequireDedicatedGrantKey {
		t.Fatal("--require-grant-key=false did not override env")
	}
	setSwitchEnv(t, map[string]string{config.EnvRequireDedicatedGrantKey: "maybe"})
	if _, _, err := loadConfig(nil); !errors.Is(err, config.ErrInvalidDriverConfig) {
		t.Fatalf("malformed strict grant key env error=%v", err)
	}
}
