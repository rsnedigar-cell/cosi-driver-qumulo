package driver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/observability"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// enterpriseRuntime holds the opt-in Wave B-F components constructed by
// InitEnterprise. A nil runtime (or nil members) means the corresponding
// feature is disabled and existing behaviour is unchanged.
type enterpriseRuntime struct {
	guardrails    *policy.GuardrailEngine
	audit         *policy.AuditLogger
	grantBackend  *FileSecretBackend
	grantRotation bool
	tracer        *observability.Tracer
}

// InitEnterprise validates and constructs the opt-in enterprise components
// from d.cfg. It must be called once before serving; invalid enabled
// configuration fails startup instead of silently degrading.
func (d *Driver) InitEnterprise() error {
	if d == nil {
		return errors.New("driver is nil")
	}
	if d.enterprise != nil {
		return nil
	}
	cfg := d.cfg
	rt := &enterpriseRuntime{}

	if cfg.EnableAudit {
		sink, err := openAuditSink(cfg.AuditFile)
		if err != nil {
			return fmt.Errorf("configure audit sink: %w", err)
		}
		signer, err := loadAuditSigner(cfg.AuditSigningKeyFile)
		if err != nil {
			return fmt.Errorf("configure audit signer: %w", err)
		}
		logger, err := policy.NewAuditLogger(signer, sink)
		if err != nil {
			return fmt.Errorf("construct audit logger: %w", err)
		}
		rt.audit = logger
	}

	if cfg.EnableGuardrails {
		profileName := cfg.EffectiveGuardrailProfile()
		profile, ok := policy.BuiltinProfile(profileName)
		if !ok {
			return fmt.Errorf("guardrail profile %q is not a built-in profile", profileName)
		}
		engine := policy.NewGuardrailEngine()
		if err := engine.RegisterProfile(profile); err != nil {
			return fmt.Errorf("register guardrail profile %q: %w", profileName, err)
		}
		if err := engine.SetDefaultProfile(profile.Name); err != nil {
			return fmt.Errorf("bind default guardrail profile %q: %w", profileName, err)
		}
		if rt.audit != nil {
			engine.AttachAuditLogger(rt.audit)
		}
		rt.guardrails = engine
	}

	if dir := strings.TrimSpace(cfg.GrantSecretFileDir); dir != "" {
		if err := ensureRestrictedDirectory(dir); err != nil {
			return fmt.Errorf("configure grant secret file directory: %w", err)
		}
		backend, err := NewFileSecretBackend(dir)
		if err != nil {
			return fmt.Errorf("construct grant secret file backend: %w", err)
		}
		rt.grantBackend = backend
	}

	if cfg.EnableGrantRotation {
		if err := ensureRestrictedDirectory(strings.TrimSpace(cfg.GrantRotationStateDir)); err != nil {
			return fmt.Errorf("configure grant rotation state directory: %w", err)
		}
		rt.grantRotation = true
	}

	if cfg.EnableTracing {
		exporter := cfg.EffectiveTraceExporter()
		switch exporter {
		case "none":
			rt.tracer = observability.NewTracer(
				observability.WithServiceName("cosi-driver-qumulo"),
			)
		case "memory":
			rt.tracer = observability.NewTracer(
				observability.WithServiceName("cosi-driver-qumulo"),
				observability.WithExporter(observability.NewMemorySpanExporter()),
			)
		case "otlp":
			if strings.TrimSpace(os.Getenv(observability.EnvOTLPTracesEndpoint)) == "" &&
				strings.TrimSpace(os.Getenv(observability.EnvOTLPEndpoint)) == "" {
				return fmt.Errorf("tracing exporter otlp requires %s or %s", observability.EnvOTLPTracesEndpoint, observability.EnvOTLPEndpoint)
			}
			tracer, err := observability.TracerFromEnv("cosi-driver-qumulo")
			if err != nil {
				return fmt.Errorf("configure tracing exporter: %w", err)
			}
			rt.tracer = tracer
		default:
			return fmt.Errorf("unsupported trace exporter %q (want none, memory, or otlp)", exporter)
		}
	}

	d.enterprise = rt
	if d.log != nil && (rt.grantRotation || rt.grantBackend != nil || rt.guardrails != nil || rt.audit != nil || rt.tracer != nil) {
		d.log.Info("enterprise features configured",
			"grantRotation", rt.grantRotation,
			"grantSecretFile", rt.grantBackend != nil,
			"guardrails", rt.guardrails != nil,
			"audit", rt.audit != nil,
			"tracing", rt.tracer != nil,
		)
	}
	return nil
}

func ensureRestrictedDirectory(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return errors.New("directory path is required")
	}
	if strings.ContainsAny(dir, "\x00\r\n") {
		return errors.New("directory path contains control characters")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("path %q is not a real directory", abs)
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("directory %q has mode %04o, want 0700", abs, info.Mode().Perm())
	}
	return nil
}

// ShutdownEnterprise flushes any opt-in background state (currently the
// tracing exporter). It is safe to call when enterprise features are off.
func (d *Driver) ShutdownEnterprise(ctx context.Context) error {
	if d == nil || d.enterprise == nil || d.enterprise.tracer == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return d.enterprise.tracer.Shutdown(ctx)
}

func (d *Driver) guardrailEngine() *policy.GuardrailEngine {
	if d == nil || d.enterprise == nil {
		return nil
	}
	return d.enterprise.guardrails
}

func (d *Driver) enterpriseAuditLogger() *policy.AuditLogger {
	if d == nil || d.enterprise == nil {
		return nil
	}
	return d.enterprise.audit
}

func (d *Driver) tracingTracer() *observability.Tracer {
	if d == nil || d.enterprise == nil {
		return nil
	}
	return d.enterprise.tracer
}

func (d *Driver) grantSecretBackend() *FileSecretBackend {
	if d == nil || d.enterprise == nil {
		return nil
	}
	return d.enterprise.grantBackend
}

func (d *Driver) grantRotationEnabled() bool {
	return d != nil && d.enterprise != nil && d.enterprise.grantRotation
}

// finishMutationAudit appends one signed audit event for a mutating COSI RPC.
// It uses a detached bounded context so a client disconnect cannot drop the
// record of a mutation Core already committed.
func (d *Driver) finishMutationAudit(ctx context.Context, action, resource string, opErr error) error {
	logger := d.enterpriseAuditLogger()
	if logger == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	outcome := policy.AuditOutcomeAllow
	reason := ""
	if opErr != nil {
		outcome = policy.AuditOutcomeError
		reason = "operation_failed"
	}
	err := logger.Emit(actx, policy.AuditEvent{
		Actor:     "cosi-driver",
		Namespace: "default",
		Action:    action,
		Resource:  resource,
		Protocol:  "admin",
		Outcome:   outcome,
		Reason:    reason,
		Metadata: map[string]string{
			"phase": "rpc",
		},
	})
	if err != nil && d.log != nil {
		d.log.Error("append mutating RPC audit event failed", "action", action, "err", err)
	}
	return err
}

func guardrailEndpointURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		return raw
	}
	return "https://" + raw
}

func (d *Driver) evaluateProvisionGuardrail(ctx context.Context, conn *qumulo.Connection, class config.Class, action, resource, fsPath string) error {
	engine := d.guardrailEngine()
	if engine == nil {
		return nil
	}
	quota := class.QuotaLimit
	if quota <= 0 {
		// The compliance guardrail evaluates positive provision quotas;
		// COSI bucket classes without an explicit quota still evaluate a
		// nominal positive value alongside TLS, path, mode and key checks.
		quota = 1
	}
	lockSpec := policy.ObjectLockSpec{}
	if class.ObjectLockEnabled {
		lockSpec = policy.ObjectLockSpec{
			Enabled:     true,
			Mode:        policy.ObjectLockModeCompliance,
			DefaultDays: 1,
		}
	}
	req := policy.ProvisionRequest{
		Namespace:          "default",
		EndpointURL:        guardrailEndpointURL(class.Endpoint),
		TLSVersion:         "1.3",
		InsecureSkipVerify: class.InsecureSkipTLSVerify,
		FSPath:             fsPath,
		QuotaBytes:         quota,
		DirectoryMode:      0o755,
		DedicatedGrantKey:  conn != nil && conn.HasDedicatedGrantKey(),
		ObjectLock:         lockSpec,
		Protocols:          []string{"s3"},
		IdentityAligned:    true,
		Actor:              "cosi-driver",
		Versioning:         class.Versioning,
	}
	decision := engine.EvaluateProvision(ctx, req)
	if !decision.Allowed {
		reason := "guardrail denied"
		if len(decision.Violations) > 0 {
			parts := make([]string, 0, len(decision.Violations))
			for _, v := range decision.Violations {
				if v.Code != "" {
					parts = append(parts, v.Code)
				} else if v.Message != "" {
					parts = append(parts, v.Message)
				}
			}
			if len(parts) > 0 {
				reason = strings.Join(parts, ",")
			}
		}
		return status.Errorf(codes.PermissionDenied, "guardrail denied %s for %q: %s", action, resource, reason)
	}
	return nil
}

func (d *Driver) evaluateDeletionGuardrail(ctx context.Context, resource, fsPath string) error {
	engine := d.guardrailEngine()
	if engine == nil {
		return nil
	}
	if strings.TrimSpace(fsPath) == "" {
		fsPath = "/"
	}
	err := engine.EvaluateDeletion(
		policy.ObjectLockSpec{},
		time.Time{},
		time.Now().UTC(),
		"admin",
		policy.WithTransitionContext(ctx),
		policy.WithTransitionTenant("default"),
		policy.WithTransitionActor("cosi-driver"),
		policy.WithTransitionResource(fsPath),
	)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "guardrail denied deletion for %q: %v", resource, err)
	}
	return nil
}

// loadAuditSigner reads either an Ed25519 private key (PEM/PKCS#8 or raw
// 64-byte key) or an HMAC-SHA256 secret (>= 32 bytes). The raw file content is
// never logged or included in errors.
func loadAuditSigner(path string) (policy.AuditSigner, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("audit signing key file is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read audit signing key file: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("audit signing key file is empty")
	}
	if block, _ := pem.Decode(raw); block != nil {
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if ed, ok := key.(ed25519.PrivateKey); ok {
				return policy.Ed25519Signer("audit-key-1", ed)
			}
		}
		return nil, errors.New("audit signing key PEM must contain an Ed25519 PKCS#8 private key")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == ed25519.PrivateKeySize {
		return policy.Ed25519Signer("audit-key-1", ed25519.PrivateKey(trimmed))
	}
	signer, err := policy.HMACSHA256Signer("audit-key-1", trimmed)
	if err != nil {
		return nil, err
	}
	return signer, nil
}

// openAuditSink supports both a concrete file path (default) and a directory
// path (trailing separator or existing directory), which uses the policy
// package's stream-per-hash durable sink.
func openAuditSink(raw string) (policy.AuditSink, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("audit file path is required")
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return nil, errors.New("audit file path contains control characters")
	}
	if strings.HasSuffix(raw, string(os.PathSeparator)) {
		return policy.NewFileAuditSink(raw)
	}
	if info, err := os.Stat(raw); err == nil && info.IsDir() {
		return policy.NewFileAuditSink(raw)
	}
	sink, err := newSingleFileAuditSink(raw)
	if err != nil {
		return nil, err
	}
	return sink, nil
}
