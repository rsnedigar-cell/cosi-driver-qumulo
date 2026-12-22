package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

var version = "1.0.0"

func main() {
	qumulo.DriverVersion = version
	cfg := csidriver.ConfigFromEnv(version)
	enterprise := csiEnterpriseConfigFromEnv()
	flags := flag.NewFlagSet("qumulo-csi-driver", flag.ExitOnError)
	flags.StringVar(&cfg.Name, "driver-name", cfg.Name, "CSI driver name")
	flags.StringVar(&cfg.Address, "driver-address", cfg.Address, "CSI gRPC endpoint (unix:///path)")
	flags.StringVar(&cfg.Mode, "mode", cfg.Mode, "service mode: controller, node, or all")
	flags.StringVar(&cfg.NodeID, "node-id", cfg.NodeID, "Kubernetes node identifier (required in node mode)")
	flags.StringVar(&cfg.Endpoint, "endpoint", cfg.Endpoint, "Qumulo REST endpoint")
	flags.StringVar(&cfg.DataServer, "data-server", cfg.DataServer, "Qumulo NFS/SMB data-plane hostname")
	flags.StringVar(&cfg.RESTPort, "rest-port", cfg.RESTPort, "Qumulo REST port")
	flags.StringVar(&cfg.BasePath, "base-path", cfg.BasePath, "Qumulo filesystem base path for CSI volumes")
	flags.StringVar(&cfg.VersionFloor, "version-floor", cfg.VersionFloor, "minimum supported Qumulo Core version")
	flags.StringVar(&cfg.CredentialsDir, "credentials-dir", cfg.CredentialsDir, "mounted Qumulo controller credential directory")
	flags.StringVar(&cfg.CAFile, "ca-file", cfg.CAFile, "Qumulo REST CA bundle")
	flags.BoolVar(&cfg.InsecureSkipTLSVerify, "insecure-skip-tls-verify", cfg.InsecureSkipTLSVerify, "disable Qumulo REST TLS verification")
	flags.StringVar(&cfg.StateDir, "state-dir", cfg.StateDir, "private node state directory")
	flags.StringVar(&cfg.KubeletRoot, "kubelet-root", cfg.KubeletRoot, "host kubelet root directory")
	flags.StringVar(&cfg.HandleKeyFile, "handle-key-file", cfg.HandleKeyFile, "shared CSI volume-handle signing key file")
	flags.StringVar(&cfg.HandleKeyID, "handle-key-id", cfg.HandleKeyID, "identifier for the active CSI volume-handle signing key")
	flags.StringVar(&cfg.PreviousHandleKeyFile, "previous-handle-key-file", cfg.PreviousHandleKeyFile, "previous CSI volume-handle verification key file")
	flags.StringVar(&cfg.PreviousHandleKeyID, "previous-handle-key-id", cfg.PreviousHandleKeyID, "identifier for the previous CSI volume-handle verification key")
	flags.BoolVar(&cfg.SnapshotsEnabled, "snapshots-enabled", cfg.SnapshotsEnabled, "enable CSI snapshots and restore (controller only; env QUMULO_CSI_SNAPSHOTS_ENABLED)")
	flags.DurationVar(&cfg.RestoreTimeout, "restore-timeout", cfg.RestoreTimeout, "upper bound for one background snapshot restore (env QUMULO_CSI_RESTORE_TIMEOUT)")
	flags.StringVar(&cfg.MetricsAddress, "metrics-address", cfg.MetricsAddress, "HTTP /metrics and /healthz listen address (empty to disable; env QUMULO_CSI_METRICS_ADDRESS)")
	enterprise.bindFlags(flags)
	printHandleVerifyPubKey := flags.Bool("print-handle-verify-pubkey", false, "print the base64 standard-encoded Ed25519 handle verification public key derived from the handle key and exit")
	allowed := flags.String("allowed-networks", strings.Join(cfg.DefaultAllowedNetworks, ","), "default comma-separated NFS/SMB client networks")
	verbosity := flags.Int("v", 0, "log verbosity (0=info, 1+=debug)")
	_ = flags.Parse(os.Args[1:])
	handleKeyFileExplicit := false
	policyIfMatchFlagSet := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "handle-key-file":
			handleKeyFileExplicit = true
		case "policy-if-match-verified":
			policyIfMatchFlagSet = true
		}
	})
	cfg.DefaultAllowedNetworks = splitList(*allowed)
	if *printHandleVerifyPubKey {
		if err := printHandleVerifyPubKeyFromConfig(cfg, handleKeyFileExplicit, os.Stdout); err != nil {
			fatal(err.Error())
		}
		return
	}
	if err := enterprise.validate(cfg.AllowUnverifiedNodeHandles); err != nil {
		fatal(err.Error())
	}
	enterprise.applyTo(&cfg)
	if policyIfMatchFlagSet {
		// NewConnection consumes this common switch for both CSI connection
		// paths; setting it only for an explicit flag preserves env precedence
		// and makes --policy-if-match-verified=false a real override.
		if err := os.Setenv(envPolicyIfMatchVerified, strconv.FormatBool(enterprise.policyIfMatchVerified)); err != nil {
			fatal(err.Error())
		}
	}
	if err := cfg.LoadHandleKey(); err != nil {
		fatal(err.Error())
	}
	if err := cfg.Validate(); err != nil {
		fatal(err.Error())
	}
	level := slog.LevelInfo
	if *verbosity > 0 {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	log.Info("starting Qumulo CSI driver", "version", version, "mode", cfg.Mode, "name", cfg.Name, "snapshots", cfg.SnapshotsEnabled,
		"journal", enterprise.enableJournal, "dataset", enterprise.enableDataset,
		"guardrails", enterprise.enableGuardrails, "audit", enterprise.enableAudit,
		"tracing", enterprise.enableTracing, "showback", enterprise.enableShowback,
		"floatingIPCount", len(enterprise.floatingIPs), "multiArray", enterprise.enableMultiArray,
		"policyIfMatchVerified", enterprise.policyIfMatchVerified)

	driver := csidriver.New(cfg, log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := csidriver.ListenAndServe(ctx, driver); err != nil {
		log.Error("CSI server exited", "err", err)
		os.Exit(1)
	}
}

func splitList(raw string) []string {
	var out []string
	for _, value := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func fatal(message string) {
	_, _ = os.Stderr.WriteString(message + "\n")
	os.Exit(2)
}

// loadPrintHandleKey reads the handle key for --print-handle-verify-pubkey
// without starting the driver or validating unrelated endpoint settings.
func loadPrintHandleKey(cfg csidriver.Config, keyFileExplicit bool) ([]byte, error) {
	readFile := func(file string) ([]byte, error) {
		if strings.TrimSpace(file) == "" {
			return nil, fmt.Errorf("CSI handle key file is required")
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read CSI handle key: %w", err)
		}
		key := []byte(strings.TrimSpace(string(raw)))
		if len(key) < 32 {
			return nil, fmt.Errorf("CSI handle key must contain at least 32 bytes")
		}
		return key, nil
	}
	if keyFileExplicit {
		return readFile(cfg.HandleKeyFile)
	}
	if len(cfg.HandleKey) > 0 {
		key := []byte(strings.TrimSpace(string(cfg.HandleKey)))
		if len(key) < 32 {
			return nil, fmt.Errorf("CSI handle key must contain at least 32 bytes")
		}
		return key, nil
	}
	if strings.TrimSpace(cfg.HandleKeyFile) != "" {
		return readFile(cfg.HandleKeyFile)
	}
	return nil, fmt.Errorf("CSI handle key is required (--handle-key-file or QUMULO_CSI_HANDLE_KEY_FILE)")
}

func printHandleVerifyPubKeyFromConfig(cfg csidriver.Config, keyFileExplicit bool, stdout io.Writer) error {
	key, err := loadPrintHandleKey(cfg, keyFileExplicit)
	if err != nil {
		return err
	}
	encoded, err := csidriver.EncodeHandleVerifyPubKey(key)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, encoded)
	return err
}
