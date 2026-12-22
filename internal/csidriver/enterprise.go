package csidriver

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

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/dataset"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/journal"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/observability"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

const (
	defaultJournalLeaseDuration = 30 * time.Second
	journalFinalizeTimeout      = 15 * time.Second
)

// EnterpriseOptions supplies explicit enterprise dependencies for embedding,
// tests, or a command that owns a richer fact/inventory provider. Supplying a
// module is itself an opt-in; nil options preserve the legacy driver behavior.
type EnterpriseOptions struct {
	JournalStore       journal.Store
	SnapshotFenceStore SnapshotFenceStore
	IdentityResolver   *NamespaceIdentityResolver
	CapacityProbe      ClusterCapacityProbe
	DatasetBackend     dataset.DatasetBackend
	DatasetStore       dataset.BindingStore
	Guardrails         *policy.GuardrailEngine
	AuditLogger        *policy.AuditLogger
	Tracer             *observability.Tracer
	// NegotiatedTLSVersion optionally supplies a live handshake probe for
	// guardrail tests or embedders. Nil uses the driver's real TLS dialer.
	NegotiatedTLSVersion func(context.Context) (string, error)
}

type enterpriseRuntime struct {
	initErr error

	journalStore      journal.Store
	journalReconciler *journal.OrphanReconciler
	journalOwner      string
	journalLease      time.Duration
	identityResolver  *NamespaceIdentityResolver
	datasetBinder     *dataset.Binder
	guardrails        *policy.GuardrailEngine
	audit             *policy.AuditLogger
	tracer            *observability.Tracer
	negotiatedTLS     func(context.Context) (string, error)
}

func newEnterpriseRuntime(d *Driver, opts EnterpriseOptions) *enterpriseRuntime {
	r := &enterpriseRuntime{
		journalStore:     opts.JournalStore,
		journalOwner:     "csi-" + newRestoreOwnerToken(),
		journalLease:     defaultJournalLeaseDuration,
		identityResolver: opts.IdentityResolver,
		guardrails:       opts.Guardrails,
		audit:            opts.AuditLogger,
		tracer:           opts.Tracer,
		negotiatedTLS:    opts.NegotiatedTLSVersion,
	}
	if r.negotiatedTLS == nil {
		r.negotiatedTLS = d.probeNegotiatedTLSVersion
	}
	setErr := func(err error) {
		if err != nil && r.initErr == nil {
			r.initErr = err
		}
	}
	if r.journalStore == nil && d.cfg.JournalEnabled && d.cfg.JournalRemoteDir == "" && d.controllerEnabled() {
		stateDir := filepath.Clean(strings.TrimSpace(d.cfg.StateDir))
		if !filepath.IsAbs(stateDir) || stateDir == string(filepath.Separator) {
			setErr(fmt.Errorf("local CSI journal requires an absolute, non-root persistent state directory"))
		} else {
			store, err := journal.NewLocalStore(filepath.Join(stateDir, "journal"))
			setErr(err)
			if err == nil {
				r.journalStore = store
			}
		}
	}
	if r.tracer == nil && d.cfg.TracingEnabled {
		switch d.cfg.TraceExporter {
		case "memory":
			r.tracer = observability.NewTracer(
				observability.WithServiceName("qumulo-csi-driver"),
				observability.WithExporter(observability.NewMemorySpanExporter()),
			)
		default:
			tracer, err := observability.TracerFromEnv("qumulo-csi-driver")
			setErr(err)
			r.tracer = tracer
		}
	}
	if r.audit == nil && d.cfg.AuditEnabled {
		sink, err := policy.NewFileAuditSink(d.cfg.AuditDir)
		setErr(err)
		if err == nil {
			signer, signerErr := loadCSIAuditSigner(d.cfg.AuditSigningKeyFile)
			setErr(signerErr)
			if signerErr == nil {
				r.audit, err = policy.NewAuditLogger(signer, sink, policy.WithAuditStreamID("qumulo-csi"))
				setErr(err)
			}
		}
	}
	if r.guardrails == nil && d.cfg.GuardrailsEnabled {
		r.guardrails = policy.NewGuardrailEngine()
		profileName := strings.TrimSpace(d.cfg.GuardrailProfile)
		if profileName == "" {
			profileName = "standard"
		}
		profile, ok := policy.BuiltinProfile(profileName)
		if !ok {
			setErr(fmt.Errorf("unknown CSI guardrail profile %q", d.cfg.GuardrailProfile))
		} else {
			setErr(r.guardrails.RegisterProfile(profile))
			setErr(r.guardrails.SetDefaultProfile(profile.Name))
		}
	}
	if r.guardrails != nil && r.audit != nil {
		r.guardrails.AttachAuditLogger(r.audit)
	}
	if opts.DatasetBackend != nil || opts.DatasetStore != nil {
		if opts.DatasetBackend == nil || opts.DatasetStore == nil {
			setErr(fmt.Errorf("CSI dataset backend and binding store must be supplied together"))
		} else {
			r.datasetBinder = dataset.NewBinder(opts.DatasetBackend, opts.DatasetStore, dataset.BinderOptions{AllowedBasePaths: []string{d.cfg.BasePath}})
		}
	}
	return r
}

func (d *Driver) namespaceIdentityResolver() *NamespaceIdentityResolver {
	if d == nil || d.enterprise == nil {
		return nil
	}
	return d.enterprise.identityResolver
}

// DatasetBinder returns the configured real dataset binder, or nil when the
// dataset feature is disabled. The backend is never silently replaced by nil.
func (d *Driver) DatasetBinder() *dataset.Binder {
	if d == nil || d.enterprise == nil {
		return nil
	}
	return d.enterprise.datasetBinder
}

// JournalStore returns the configured intent store, or nil when journaling is
// disabled. It is exposed for health checks and embedding, not for bypassing
// fenced operation transitions.
func (d *Driver) JournalStore() journal.Store {
	if d == nil || d.enterprise == nil {
		return nil
	}
	return d.enterprise.journalStore
}

// GuardrailEngine returns the configured policy engine, if guardrails were
// explicitly enabled or injected.
func (d *Driver) GuardrailEngine() *policy.GuardrailEngine {
	if d == nil || d.enterprise == nil {
		return nil
	}
	return d.enterprise.guardrails
}

// InitializeEnterprise performs fallible remote initialization and a
// synchronous journal recovery pass. ListenAndServe calls it before opening
// the CSI socket; embedders using NewWithEnterpriseOptions may call it directly.
func (d *Driver) InitializeEnterprise(ctx context.Context) error {
	if d == nil {
		return fmt.Errorf("CSI driver is required")
	}
	if d.enterprise == nil {
		return nil
	}
	if d.enterprise.initErr != nil {
		return d.enterprise.initErr
	}
	if err := d.cfg.Validate(); err != nil {
		return err
	}
	var conn *qumulo.Connection
	connection := func() (*qumulo.Connection, error) {
		if conn != nil {
			return conn, nil
		}
		backend, err := d.connector.Connect(ctx, d.cfg.Endpoint, d.cfg.RESTPort, nil)
		if err != nil {
			return nil, err
		}
		qb, ok := backend.(*qumuloBackend)
		if !ok || qb.conn == nil {
			return nil, fmt.Errorf("enterprise remote initialization requires the Qumulo REST backend")
		}
		conn = qb.conn
		return conn, nil
	}
	if d.cfg.JournalRemoteDir != "" && d.enterprise.journalStore == nil {
		if !d.cfg.PolicyIfMatchVerified {
			return fmt.Errorf("remote journal requires verified If-Match support")
		}
		c, err := connection()
		if err != nil {
			return fmt.Errorf("connect remote CSI journal: %w", err)
		}
		d.enterprise.journalStore = journal.NewFileStore(c, d.cfg.JournalRemoteDir)
		d.configureJournalReconciler()
	}
	if d.cfg.DatasetEnabled && d.enterprise.datasetBinder == nil {
		c, err := connection()
		if err != nil {
			return fmt.Errorf("connect CSI dataset backend: %w", err)
		}
		store, err := dataset.NewFileBindingStore(d.cfg.DatasetStateDir)
		if err != nil {
			return fmt.Errorf("open CSI dataset binding store: %w", err)
		}
		backend := newQumuloDatasetBackend(c, d.cfg.DefaultAllowedNetworks)
		if backend == nil {
			return fmt.Errorf("CSI dataset backend is unavailable")
		}
		d.enterprise.datasetBinder = dataset.NewBinder(backend, store, dataset.BinderOptions{AllowedBasePaths: []string{d.cfg.BasePath}})
	}
	if d.enterprise.journalReconciler != nil {
		if err := d.enterprise.journalReconciler.RunOnce(ctx); err != nil {
			return fmt.Errorf("initial CSI journal recovery: %w", err)
		}
	}
	return nil
}

func (d *Driver) startEnterprise(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if d.enterprise != nil && d.enterprise.journalReconciler != nil {
			_ = d.enterprise.journalReconciler.Start(ctx)
		} else {
			<-ctx.Done()
		}
	}()
	return done
}

func (d *Driver) shutdownEnterprise() {
	if d == nil || d.enterprise == nil || d.enterprise.tracer == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.enterprise.tracer.Shutdown(ctx); err != nil {
		d.log.Warn("CSI tracer shutdown failed", "err", err)
	}
}

// loadCSIAuditSigner reads an Ed25519 PKCS#8/raw private key or an HMAC secret.
// Key material is never included in returned errors or logs.
func loadCSIAuditSigner(path string) (policy.AuditSigner, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, fmt.Errorf("read CSI audit signing key: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("CSI audit signing key is empty")
	}
	if block, _ := pem.Decode(raw); block != nil {
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("CSI audit signing PEM must contain an Ed25519 PKCS#8 private key")
		}
		ed, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("CSI audit signing PEM must contain an Ed25519 PKCS#8 private key")
		}
		return policy.Ed25519Signer("csi-audit-key-1", ed)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == ed25519.PrivateKeySize {
		return policy.Ed25519Signer("csi-audit-key-1", ed25519.PrivateKey(trimmed))
	}
	return policy.HMACSHA256Signer("csi-audit-key-1", trimmed)
}
