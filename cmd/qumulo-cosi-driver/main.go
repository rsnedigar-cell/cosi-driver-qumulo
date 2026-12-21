package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

var version = "1.0.0"

// EnvLegacyBucketBindings names the environment variable carrying
// operator-verified v0.2.0 legacy bucket bindings as comma-separated
// request=legacyBucket pairs (for example "bc-photos.claim=bc-photos"). A
// binding is installed only for buckets the operator has migrated with
// driver.MigrateLegacyBucketWithVerifiedBinding; it makes create retries
// resolve to the migrated bucket instead of deriving an empty replacement.
const EnvLegacyBucketBindings = "QUMULO_LEGACY_BUCKET_BINDINGS"

// parseLegacyBucketBindings parses the EnvLegacyBucketBindings value.
// Whitespace around pairs, names and the separator is ignored; empty input
// yields no bindings. Malformed pairs, invalid legacy bucket names and
// duplicate request names are errors so a typo fails startup instead of
// silently stranding a migrated bucket.
func parseLegacyBucketBindings(value string) (map[string]string, error) {
	bindings := make(map[string]string)
	for _, pair := range strings.Split(value, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		request, legacy, ok := strings.Cut(pair, "=")
		request = strings.TrimSpace(request)
		legacy = strings.TrimSpace(legacy)
		if !ok || request == "" || legacy == "" {
			return nil, fmt.Errorf("%s: malformed binding %q, want request=legacyBucket", EnvLegacyBucketBindings, pair)
		}
		if err := naming.ValidateBucketName(legacy); err != nil {
			return nil, fmt.Errorf("%s: binding for request %q: %w", EnvLegacyBucketBindings, request, err)
		}
		if _, dup := bindings[request]; dup {
			return nil, fmt.Errorf("%s: duplicate binding for request %q", EnvLegacyBucketBindings, request)
		}
		bindings[request] = legacy
	}
	return bindings, nil
}

// applyLegacyBucketBindings installs bindings parsed from value (see
// EnvLegacyBucketBindings) on d. It reports configuration errors; the
// caller decides whether they are fatal.
func applyLegacyBucketBindings(d *driver.Driver, value string, log *slog.Logger) error {
	bindings, err := parseLegacyBucketBindings(value)
	if err != nil {
		return err
	}
	if len(bindings) == 0 {
		return nil
	}
	if err := d.SetLegacyBucketBindings(bindings); err != nil {
		return fmt.Errorf("%s: %w", EnvLegacyBucketBindings, err)
	}
	if log != nil {
		for request, legacy := range bindings {
			log.Info("installed verified legacy bucket binding", "env", EnvLegacyBucketBindings, "requestName", request, "bucket", legacy)
		}
	}
	return nil
}

// loadConfig builds the driver configuration from the environment and then
// the command line (flags override the environment), and validates the
// result. Every switch the Helm chart and Kustomize base expose is read here:
// QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES, QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP,
// QUMULO_CREDENTIALS_SECRET_NAME and QUMULO_CREDENTIALS_SECRET_NAMESPACE.
func loadConfig(args []string) (config.Driver, int, error) {
	cfg, envErr := config.LoadFromEnv()
	fs := flag.NewFlagSet("qumulo-cosi-driver", flag.ContinueOnError)
	fs.StringVar(&cfg.Address, "driver-address", cfg.Address, "gRPC listen address (unix:///path or host:port)")
	fs.StringVar(&cfg.Name, "driver-name", first(cfg.Name, naming.DriverName), "COSI driver name; must match BucketClass.driverName")
	fs.StringVar(&cfg.MetricsAddress, "metrics-address", cfg.MetricsAddress, "Prometheus /metrics listen address (empty to disable)")
	fs.StringVar(&cfg.DefaultEndpoint, "endpoint", cfg.DefaultEndpoint, "default Qumulo REST host")
	fs.StringVar(&cfg.DefaultRESTPort, "rest-port", cfg.DefaultRESTPort, "default Qumulo REST port")
	fs.StringVar(&cfg.Kubeconfig, "kubeconfig", cfg.Kubeconfig, "optional kubeconfig for out-of-cluster secret reads")
	fs.StringVar(&cfg.DriverNamespace, "secret-namespace", cfg.DriverNamespace, "default namespace for credentials secrets")
	fs.StringVar(&cfg.CredentialsSecretName, "credentials-secret-name", cfg.CredentialsSecretName, "driver-level Qumulo credentials Secret used by every RPC (create, grant, revoke, delete); empty uses the mounted credentials directory or environment ("+config.EnvCredentialsSecretName+")")
	fs.StringVar(&cfg.CredentialsSecretNamespace, "credentials-secret-namespace", cfg.CredentialsSecretNamespace, "namespace of --credentials-secret-name (defaults to --secret-namespace) ("+config.EnvCredentialsSecretNamespace+")")
	fs.StringVar(&cfg.CAFile, "ca-file", cfg.CAFile, "PEM CA bundle used to verify the Qumulo REST endpoint for every RPC")
	fs.BoolVar(&cfg.EnableGRPCReflection, "enable-grpc-reflection", cfg.EnableGRPCReflection, "expose the gRPC reflection service (debugging only; disabled by default)")
	fs.BoolVar(&cfg.AllowUnconditionalPolicyWrites, "allow-unconditional-policy-writes", cfg.AllowUnconditionalPolicyWrites, "permit bucket-policy writes without a working ETag precondition; only safe with a single coordinated policy writer ("+config.EnvAllowUnconditionalPolicyWrites+")")
	fs.BoolVar(&cfg.AllowTokenPasswordOverlap, "allow-token-password-overlap", cfg.AllowTokenPasswordOverlap, "during a credential transition, accept a credential source holding both a token and username/password and use the token ("+config.EnvAllowTokenPasswordOverlap+")")
	fs.BoolVar(&cfg.RequireDedicatedGrantKey, "require-grant-key", cfg.RequireDedicatedGrantKey, "require a dedicated grant.key for COSI grant replay records instead of deriving one from the Qumulo REST credential ("+config.EnvRequireDedicatedGrantKey+")")
	fs.BoolVar(&cfg.LeaderElectionEnabled, "leader-election", cfg.LeaderElectionEnabled, "elect a single leader via a Kubernetes Lease before serving; only the leader runs the COSI server ("+config.EnvLeaderElection+")")
	fs.StringVar(&cfg.LeaderElectionNamespace, "leader-election-namespace", cfg.LeaderElectionNamespace, "namespace of the leader-election Lease (defaults to --secret-namespace) ("+config.EnvLeaderElectionNamespace+")")
	fs.StringVar(&cfg.LeaderElectionLeaseName, "leader-election-lease-name", cfg.LeaderElectionLeaseName, "name of the leader-election Lease ("+config.EnvLeaderElectionLeaseName+")")
	fs.StringVar(&cfg.LeaderElectionIdentity, "leader-election-identity", cfg.LeaderElectionIdentity, "leader-election holder identity for this replica (defaults to POD_NAME or hostname) ("+config.EnvLeaderElectionIdentity+")")
	fs.BoolVar(&cfg.EnableGrantRotation, "enable-grant-rotation", cfg.EnableGrantRotation, "enable hardened two-key grant rotation state ("+config.EnvEnableGrantRotation+")")
	fs.StringVar(&cfg.GrantRotationStateDir, "grant-rotation-state-dir", cfg.GrantRotationStateDir, "directory for durable grant rotation state ("+config.EnvGrantRotationStateDir+")")
	fs.DurationVar(&cfg.GrantRotationInterval, "grant-rotation-interval", cfg.EffectiveGrantRotationInterval(), "primary grant credential lifetime before rotation ("+config.EnvGrantRotationInterval+")")
	fs.StringVar(&cfg.GrantSecretFileDir, "grant-secret-file-dir", cfg.GrantSecretFileDir, "directory for the file-backed off-filesystem grant secret store ("+config.EnvGrantSecretFileDir+")")
	fs.BoolVar(&cfg.EnableGuardrails, "enable-guardrails", cfg.EnableGuardrails, "enable policy guardrail evaluation before bucket/grant mutations ("+config.EnvEnableGuardrails+")")
	fs.StringVar(&cfg.GuardrailProfile, "guardrail-profile", cfg.GuardrailProfile, "built-in guardrail compliance profile ("+config.EnvGuardrailProfile+")")
	fs.BoolVar(&cfg.EnableAudit, "enable-audit", cfg.EnableAudit, "enable signed durable audit events for mutating RPCs ("+config.EnvEnableAudit+")")
	fs.StringVar(&cfg.AuditFile, "audit-file", cfg.AuditFile, "signed audit log file (or directory) path ("+config.EnvAuditFile+")")
	fs.StringVar(&cfg.AuditSigningKeyFile, "audit-signing-key-file", cfg.AuditSigningKeyFile, "file containing the audit signing key ("+config.EnvAuditSigningKeyFile+")")
	fs.BoolVar(&cfg.EnableTracing, "enable-tracing", cfg.EnableTracing, "enable gRPC server span tracing ("+config.EnvEnableTracing+")")
	fs.StringVar(&cfg.TraceExporter, "trace-exporter", cfg.TraceExporter, "trace exporter: none, memory, or otlp ("+config.EnvTraceExporter+")")
	fs.DurationVar(&cfg.LeaseDuration, "leader-election-lease-duration", cfg.LeaseDuration, "leader-election Lease duration ("+config.EnvLeaderElectionLeaseDuration+")")
	fs.DurationVar(&cfg.RenewDeadline, "leader-election-renew-deadline", cfg.RenewDeadline, "leader-election renew deadline ("+config.EnvLeaderElectionRenewDeadline+")")
	fs.DurationVar(&cfg.RetryPeriod, "leader-election-retry-period", cfg.RetryPeriod, "leader-election retry period ("+config.EnvLeaderElectionRetryPeriod+")")
	extraNS := fs.String("secret-namespaces", strings.Join(cfg.SecretNamespaces, ","), "comma-separated extra namespaces the driver may read secrets from (* for all)")
	v := fs.Int("v", 0, "log verbosity (0=info, 1+=debug)")
	if err := fs.Parse(args); err != nil {
		return cfg, 0, err
	}
	if *extraNS != "" {
		cfg.SecretNamespaces = splitCSV(*extraNS)
	}
	cfg.CredentialsSecretName = strings.TrimSpace(cfg.CredentialsSecretName)
	cfg.CredentialsSecretNamespace = strings.TrimSpace(cfg.CredentialsSecretNamespace)
	cfg.LeaderElectionNamespace = strings.TrimSpace(cfg.LeaderElectionNamespace)
	cfg.LeaderElectionLeaseName = strings.TrimSpace(cfg.LeaderElectionLeaseName)
	cfg.LeaderElectionIdentity = strings.TrimSpace(cfg.LeaderElectionIdentity)
	cfg.GrantRotationStateDir = strings.TrimSpace(cfg.GrantRotationStateDir)
	cfg.GrantSecretFileDir = strings.TrimSpace(cfg.GrantSecretFileDir)
	cfg.GuardrailProfile = strings.TrimSpace(cfg.GuardrailProfile)
	cfg.AuditFile = strings.TrimSpace(cfg.AuditFile)
	cfg.AuditSigningKeyFile = strings.TrimSpace(cfg.AuditSigningKeyFile)
	cfg.TraceExporter = strings.ToLower(strings.TrimSpace(cfg.TraceExporter))
	if envErr != nil {
		return cfg, *v, envErr
	}
	return cfg, *v, cfg.Validate()
}

func main() {
	qumulo.DriverVersion = version
	cfg, verbosity, err := loadConfig(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		slog.Error("invalid driver configuration", "err", err)
		os.Exit(2)
	}

	level := slog.LevelInfo
	if verbosity > 0 {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	log.Info("starting qumulo COSI driver", "version", version, "name", cfg.Name, "addr", cfg.Address)

	var secrets config.SecretReader
	const serviceAccountToken = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	hasKubeCredentials := cfg.Kubeconfig != ""
	if !hasKubeCredentials {
		if _, err := os.Stat(serviceAccountToken); err == nil {
			hasKubeCredentials = true
		} else if !os.IsNotExist(err) {
			log.Warn("cannot inspect Kubernetes service-account token; class-referenced secrets are disabled", "err", err)
		}
	}
	if hasKubeCredentials {
		ks, err := config.NewKubeSecrets(cfg.Kubeconfig)
		if err != nil {
			log.Warn("kubernetes client unavailable; class-referenced secrets will fail", "err", err)
		} else {
			secrets = ks
		}
	} else {
		log.Info("Kubernetes secret reader disabled; using mounted Qumulo credentials")
	}

	if cfg.InsecureSkipTLS {
		log.Warn("TLS verification of the Qumulo endpoint is disabled for every RPC", "env", config.EnvInsecureTLS)
	}
	if !cfg.AllowUnconditionalPolicyWrites && !cfg.PolicyIfMatchVerified {
		log.Warn("managed creates and policy changes disabled until policy If-Match is qualified or exclusive ownership configured", "env", config.EnvPolicyIfMatchVerified)
	}
	if cfg.AllowUnconditionalPolicyWrites {
		log.Warn("unconditional bucket-policy writes are allowed; run exactly one driver replica and no external policy editors", "env", config.EnvAllowUnconditionalPolicyWrites)
	}
	if cfg.AllowTokenPasswordOverlap {
		log.Warn("credential sources holding both a token and username/password are accepted and the token is used; disable once the credential transition is complete", "env", config.EnvAllowTokenPasswordOverlap)
	}
	if !cfg.RequireDedicatedGrantKey {
		log.Warn("dedicated grant.key is not enforced; COSI grant replay records will fall back to a key derived from the Qumulo REST credential unless grant.key is configured; enable this requirement for new installations", "env", config.EnvRequireDedicatedGrantKey, "flag", "--require-grant-key")
	}
	if cfg.CredentialsSecretName != "" {
		log.Info("using the driver-level Qumulo credentials Secret for every RPC", "secret", cfg.CredentialsSecretName, "namespace", cfg.DriverCredentialsSecretNamespace())
	}
	for _, w := range cfg.Warnings() {
		log.Warn(w)
	}
	preflightCtx, cancelPreflight := context.WithTimeout(context.Background(), 30*time.Second)
	if err := config.PreflightCredentials(preflightCtx, cfg, secrets); err != nil {
		// Not fatal: a Secret may be created after the driver starts. Every
		// RPC resolves credentials again and fails with the same error.
		log.Error("driver-level Qumulo credentials or trust bundle are not usable yet", "err", err)
	}
	cancelPreflight()

	d := driver.New(cfg, secrets, log, driver.NewMetrics())
	if err := applyLegacyBucketBindings(d, os.Getenv(EnvLegacyBucketBindings), log); err != nil {
		log.Error("invalid legacy bucket bindings", "err", err)
		os.Exit(2)
	}
	if err := d.InitEnterprise(); err != nil {
		log.Error("invalid enterprise configuration", "err", err)
		os.Exit(2)
	}
	shutdownEnterprise := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := d.ShutdownEnterprise(shutdownCtx); err != nil {
			log.Error("enterprise shutdown failed", "err", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if cfg.LeaderElectionEnabled {
		if err := serveWithLeaderElection(ctx, stop, cfg, d, log); err != nil {
			log.Error("server exited", "err", err)
			shutdownEnterprise()
			os.Exit(1)
		}
		shutdownEnterprise()
		return
	}
	// /readyz is meaningful even without election: it reports shutdown
	// and (when an endpoint is configured) a cached cluster check.
	readiness := driver.NewReadinessChecker(driver.ReadinessOptions{Probe: readinessProbeFor(cfg, d)})
	if err := driver.ListenAndServeWithOptions(ctx, cfg.Address, cfg.MetricsAddress, d, log, driver.ServerOptions{Readiness: readiness}); err != nil {
		log.Error("server exited", "err", err)
		shutdownEnterprise()
		os.Exit(1)
	}
	shutdownEnterprise()
}

// readinessProbeFor returns the cluster reachability probe for /readyz, or
// nil when no default endpoint is configured (readiness then only tracks
// shutdown, and leadership when election is enabled).
func readinessProbeFor(cfg config.Driver, d *driver.Driver) driver.ReadinessProbeFunc {
	if strings.TrimSpace(cfg.DefaultEndpoint) == "" {
		return nil
	}
	return func(probeCtx context.Context) error { return d.ReadinessProbe(probeCtx) }
}

// newKubernetesClient builds the client used for leader election. It is a
// variable so tests can substitute a fake clientset.
var newKubernetesClient = driver.NewKubernetesClient

// serveWithLeaderElection acquires the Kubernetes Lease before starting the
// COSI gRPC server. OnStartedLeading runs the server on a context cancelled
// when leadership is lost; OnStoppedLeading cancels the process context so
// the replica exits cleanly and the standby can take over after lease
// expiry. No replica serves writes without holding the Lease.
//
// The metrics/readiness HTTP server runs on every replica for the whole
// election: a standby answers /healthz 200 (liveness must not kill it),
// /readyz 503 "not leader", and /metrics, while the leader additionally
// serves gRPC. That split is why the leader's ListenAndServeWithOptions
// call below passes an empty metrics address.
func serveWithLeaderElection(ctx context.Context, stop context.CancelFunc, cfg config.Driver, d *driver.Driver, log *slog.Logger) error {
	client, err := newKubernetesClient(cfg.Kubeconfig)
	if err != nil {
		// Fail closed: with election enabled we must not fall back to an
		// uncoordinated server that could race a second replica.
		return fmt.Errorf("leader election requires a Kubernetes client: %w", err)
	}

	var readiness *driver.ReadinessChecker
	var serverErrMu sync.Mutex
	var serverErr error

	elector, err := driver.NewLeaderElector(client, cfg, log,
		func(leaderCtx context.Context) {
			// Only the leader reaches here. Install the Lease-scoped
			// context before serving so detached rollbacks/mutations are
			// cancelled the moment the Lease is lost, instead of outliving
			// it (client-go cancels leaderCtx on Lease loss); ListenAndServe
			// additionally bounds its graceful drain on the same context.
			d.SetLeadershipContext(leaderCtx)
			defer d.SetLeadershipContext(nil)
			err := driver.ListenAndServeWithOptions(leaderCtx, cfg.Address, "", d, log, driver.ServerOptions{Readiness: readiness})
			if err != nil {
				serverErrMu.Lock()
				serverErr = err
				serverErrMu.Unlock()
				log.Error("COSI server exited while leader", "err", err)
			}
			stop()
		},
		func() {
			log.Warn("leader election stopped; exiting so a standby can take over cleanly")
			stop()
		})
	if err != nil {
		return err
	}
	// readiness is assigned before Run (and therefore before client-go
	// spawns the OnStartedLeading goroutine that reads it, and before
	// the HTTP goroutine below starts), so both readers observe it
	// without a lock.
	readiness = driver.NewReadinessChecker(driver.ReadinessOptions{
		LeaderRequired: true,
		IsLeader:       func() bool { return elector.IsLeader() },
		Probe:          readinessProbeFor(cfg, d),
	})

	var httpSrv *http.Server
	var httpErrMu sync.Mutex
	var httpErr error
	if strings.TrimSpace(cfg.MetricsAddress) != "" {
		lis, err := net.Listen("tcp", cfg.MetricsAddress)
		if err != nil {
			return fmt.Errorf("metrics listen %s: %w", cfg.MetricsAddress, err)
		}
		httpSrv = &http.Server{Handler: driver.HTTPHandler(readiness, d.Metrics()), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			log.Info("metrics listening", "addr", lis.Addr().String())
			if err := httpSrv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				httpErrMu.Lock()
				httpErr = err
				httpErrMu.Unlock()
			}
		}()
		defer func() {
			readiness.MarkShuttingDown()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
		}()
	}

	log.Info("leader election enabled; waiting to acquire Lease before serving",
		"namespace", elector.Namespace(), "lease", elector.LeaseName(), "identity", elector.Identity(),
		"leaseDuration", elector.LeaseDuration().String(), "renewDeadline", elector.RenewDeadline().String(), "retryPeriod", elector.RetryPeriod().String())
	runErr := elector.Run(ctx)
	readiness.MarkShuttingDown()
	// Run returns after OnStoppedLeading; the server runs on its own
	// goroutine from OnStartedLeading. Wait for it to finish graceful
	// shutdown before the process exits (CallbackDone is also closed when
	// leadership was never acquired, so this never hangs in that case).
	<-elector.CallbackDone()
	serverErrMu.Lock()
	leaderErr := serverErr
	serverErrMu.Unlock()
	if httpSrv != nil {
		// The deferred shutdown above runs on return; capture a serve
		// error (for example a closed listener) before that.
		httpErrMu.Lock()
		serveErr := httpErr
		httpErrMu.Unlock()
		return errors.Join(runErr, leaderErr, serveErr)
	}
	return errors.Join(runErr, leaderErr)
}

func first(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
