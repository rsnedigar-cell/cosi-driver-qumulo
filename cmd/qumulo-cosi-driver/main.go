package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
)

var version = "0.2.0"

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
	if envErr != nil {
		return cfg, *v, envErr
	}
	return cfg, *v, cfg.Validate()
}

func main() {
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
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := driver.ListenAndServe(ctx, cfg.Address, cfg.MetricsAddress, d, log); err != nil {
		log.Error("server exited", "err", err)
		os.Exit(1)
	}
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
