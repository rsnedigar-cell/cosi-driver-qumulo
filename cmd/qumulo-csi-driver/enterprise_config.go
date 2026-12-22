package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"unicode"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/observability"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
)

// CSI enterprise environment names are parsed in the command package while
// the corresponding runtime consumers are wired in csidriver. Keeping strict
// parsing here prevents malformed opt-ins from silently changing behaviour.
const (
	envCSIEnableJournal       = "QUMULO_CSI_ENABLE_JOURNAL"
	envCSIJournalRemoteDir    = "QUMULO_CSI_JOURNAL_REMOTE_DIR"
	envCSIEnableDataset       = "QUMULO_CSI_ENABLE_DATASET"
	envCSIEnableGuardrails    = "QUMULO_CSI_ENABLE_GUARDRAILS"
	envCSIGuardrailProfile    = "QUMULO_CSI_GUARDRAIL_PROFILE"
	envCSIEnableAudit         = "QUMULO_CSI_ENABLE_AUDIT"
	envCSIAuditDir            = "QUMULO_CSI_AUDIT_DIR"
	envCSIAuditFile           = "QUMULO_CSI_AUDIT_FILE"
	envCSIAuditSigningKeyFile = "QUMULO_CSI_AUDIT_SIGNING_KEY_FILE"
	envCSIEnableTracing       = "QUMULO_CSI_ENABLE_TRACING"
	envCSITraceExporter       = "QUMULO_CSI_TRACE_EXPORTER"
	envCSIEnableShowback      = "QUMULO_CSI_ENABLE_SHOWBACK"
	envCSIFloatingIPs         = "QUMULO_CSI_FLOATING_IPS"
	envCSIEnableMultiArray    = "QUMULO_CSI_ENABLE_MULTI_ARRAY"
	envPolicyIfMatchVerified  = "QUMULO_POLICY_IF_MATCH_VERIFIED"
)

type csiEnterpriseConfig struct {
	enableJournal         bool
	journalRemoteDir      string
	enableDataset         bool
	enableGuardrails      bool
	guardrailProfile      string
	enableAudit           bool
	auditFile             string
	auditSigningKeyFile   string
	enableTracing         bool
	traceExporter         string
	otlpEndpoint          string
	enableShowback        bool
	floatingIPs           []string
	floatingIPsFlag       string
	enableMultiArray      bool
	policyIfMatchVerified bool
	configErrors          []error
}

func strictCSIBoolEnv(key string) (bool, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return false, nil
	}
	value, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean (use true or false)", key, raw)
	}
	return value, nil
}

func csiEnterpriseConfigFromEnv() csiEnterpriseConfig {
	var cfg csiEnterpriseConfig
	for _, item := range []struct {
		key    string
		target *bool
	}{
		{envCSIEnableJournal, &cfg.enableJournal},
		{envCSIEnableDataset, &cfg.enableDataset},
		{envCSIEnableGuardrails, &cfg.enableGuardrails},
		{envCSIEnableAudit, &cfg.enableAudit},
		{envCSIEnableTracing, &cfg.enableTracing},
		{envCSIEnableShowback, &cfg.enableShowback},
		{envCSIEnableMultiArray, &cfg.enableMultiArray},
		{envPolicyIfMatchVerified, &cfg.policyIfMatchVerified},
	} {
		value, err := strictCSIBoolEnv(item.key)
		if err != nil {
			cfg.configErrors = append(cfg.configErrors, err)
			continue
		}
		*item.target = value
	}
	cfg.journalRemoteDir = strings.TrimSpace(os.Getenv(envCSIJournalRemoteDir))
	cfg.guardrailProfile = strings.TrimSpace(os.Getenv(envCSIGuardrailProfile))
	auditDirEnv := strings.TrimSpace(os.Getenv(envCSIAuditDir))
	auditFileEnv := strings.TrimSpace(os.Getenv(envCSIAuditFile))
	if auditDirEnv != "" && auditFileEnv != "" && path.Clean(auditDirEnv) != path.Clean(auditFileEnv) {
		cfg.configErrors = append(cfg.configErrors, fmt.Errorf("%s and %s are conflicting; set one or identical paths", envCSIAuditDir, envCSIAuditFile))
	}
	cfg.auditFile = auditDirEnv
	if cfg.auditFile == "" {
		cfg.auditFile = auditFileEnv
	}
	cfg.auditSigningKeyFile = strings.TrimSpace(os.Getenv(envCSIAuditSigningKeyFile))
	cfg.traceExporter = strings.ToLower(strings.TrimSpace(os.Getenv(envCSITraceExporter)))
	cfg.otlpEndpoint = firstNonemptyEnvironment(observability.EnvOTLPTracesEndpoint, observability.EnvOTLPEndpoint)
	cfg.floatingIPs = splitList(os.Getenv(envCSIFloatingIPs))
	cfg.floatingIPsFlag = strings.Join(cfg.floatingIPs, ",")
	return cfg
}

func firstNonemptyEnvironment(keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return ""
}

func (c *csiEnterpriseConfig) bindFlags(fs *flag.FlagSet) {
	fs.BoolVar(&c.enableJournal, "enable-journal", c.enableJournal, "enable the CSI operation journal ("+envCSIEnableJournal+")")
	fs.StringVar(&c.journalRemoteDir, "journal-remote-dir", c.journalRemoteDir, "Qumulo directory for the shared CSI journal ("+envCSIJournalRemoteDir+")")
	fs.BoolVar(&c.enableDataset, "enable-dataset", c.enableDataset, "enable authenticated CSI dataset bindings ("+envCSIEnableDataset+")")
	fs.BoolVar(&c.enableGuardrails, "enable-guardrails", c.enableGuardrails, "enable CSI policy guardrails ("+envCSIEnableGuardrails+")")
	fs.StringVar(&c.guardrailProfile, "guardrail-profile", c.guardrailProfile, "CSI guardrail compliance profile ("+envCSIGuardrailProfile+")")
	fs.BoolVar(&c.enableAudit, "enable-audit", c.enableAudit, "enable signed CSI audit events ("+envCSIEnableAudit+")")
	fs.StringVar(&c.auditFile, "audit-dir", c.auditFile, "signed CSI audit log directory ("+envCSIAuditDir+")")
	fs.StringVar(&c.auditFile, "audit-file", c.auditFile, "alias for --audit-dir ("+envCSIAuditFile+")")
	fs.StringVar(&c.auditSigningKeyFile, "audit-signing-key-file", c.auditSigningKeyFile, "CSI audit signing key file ("+envCSIAuditSigningKeyFile+")")
	fs.BoolVar(&c.enableTracing, "enable-tracing", c.enableTracing, "enable CSI tracing ("+envCSIEnableTracing+")")
	fs.StringVar(&c.traceExporter, "trace-exporter", c.traceExporter, "CSI trace exporter: none, memory, or otlp ("+envCSITraceExporter+")")
	fs.StringVar(&c.otlpEndpoint, "otlp-endpoint", c.otlpEndpoint, "OTLP/HTTP collector endpoint ("+observability.EnvOTLPTracesEndpoint+" or "+observability.EnvOTLPEndpoint+")")
	fs.BoolVar(&c.enableShowback, "enable-showback", c.enableShowback, "enable CSI namespace showback collection ("+envCSIEnableShowback+")")
	fs.StringVar(&c.floatingIPsFlag, "floating-ips", strings.Join(c.floatingIPs, ","), "comma-separated CSI floating data-plane IP addresses ("+envCSIFloatingIPs+")")
	fs.BoolVar(&c.enableMultiArray, "enable-multi-array", c.enableMultiArray, "enable verified per-request Qumulo array selection ("+envCSIEnableMultiArray+")")
	fs.BoolVar(&c.policyIfMatchVerified, "policy-if-match-verified", c.policyIfMatchVerified, "confirm that the target Core build enforces stale If-Match rejection ("+envPolicyIfMatchVerified+")")
}

func validCSIProcessPath(name, value string, remote bool) error {
	if value == "" || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return fmt.Errorf("%s must be non-empty and contain no control characters", name)
	}
	clean := path.Clean(value)
	if !strings.HasPrefix(value, "/") || clean != value || clean == "/" {
		kind := "local filesystem"
		if remote {
			kind = "Qumulo"
		}
		return fmt.Errorf("%s=%q must be a clean absolute non-root %s path", name, value, kind)
	}
	return nil
}

func (c *csiEnterpriseConfig) validate(allowUnverifiedNodeHandles bool) error {
	errs := append([]error(nil), c.configErrors...)
	c.floatingIPs = splitList(c.floatingIPsFlag)
	for _, value := range c.floatingIPs {
		if net.ParseIP(value) == nil {
			errs = append(errs, fmt.Errorf("%s entry %q is not a valid IP address", envCSIFloatingIPs, value))
		}
	}
	c.otlpEndpoint = strings.TrimSpace(c.otlpEndpoint)
	if value := strings.TrimSpace(c.journalRemoteDir); value != "" {
		if err := validCSIProcessPath(envCSIJournalRemoteDir, value, true); err != nil {
			errs = append(errs, err)
		}
	}
	c.journalRemoteDir = strings.TrimSpace(c.journalRemoteDir)
	c.guardrailProfile = strings.TrimSpace(c.guardrailProfile)
	c.auditFile = strings.TrimSpace(c.auditFile)
	c.auditSigningKeyFile = strings.TrimSpace(c.auditSigningKeyFile)
	c.traceExporter = strings.ToLower(strings.TrimSpace(c.traceExporter))
	if c.enableGuardrails {
		profile := c.guardrailProfile
		if profile == "" {
			profile = "standard"
		}
		if _, ok := policy.BuiltinProfile(profile); !ok {
			errs = append(errs, fmt.Errorf("%s=%q is not a built-in guardrail profile", envCSIGuardrailProfile, c.guardrailProfile))
		}
	}
	if c.enableAudit {
		if err := validCSIProcessPath(envCSIAuditDir+"/"+envCSIAuditFile, c.auditFile, false); err != nil {
			errs = append(errs, fmt.Errorf("%s (or %s) is required when audit is enabled: %w", envCSIAuditDir, envCSIAuditFile, err))
		}
		if err := validCSIProcessPath(envCSIAuditSigningKeyFile, c.auditSigningKeyFile, false); err != nil {
			errs = append(errs, fmt.Errorf("%s is required when audit is enabled: %w", envCSIAuditSigningKeyFile, err))
		}
	}
	if c.enableTracing {
		switch c.traceExporter {
		case "", "none", "memory":
		case "otlp":
			if c.otlpEndpoint == "" {
				errs = append(errs, fmt.Errorf("otlp tracing requires %s or %s", observability.EnvOTLPTracesEndpoint, observability.EnvOTLPEndpoint))
			}
		default:
			errs = append(errs, fmt.Errorf("%s=%q must be one of none, memory, otlp", envCSITraceExporter, c.traceExporter))
		}
	}
	if c.enableMultiArray && allowUnverifiedNodeHandles {
		errs = append(errs, fmt.Errorf("%s cannot be combined with QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES: multi-array nodes require verified endpoint-bound handles", envCSIEnableMultiArray))
	}
	return errors.Join(errs...)
}

func (c *csiEnterpriseConfig) applyTo(cfg *csidriver.Config) {
	if cfg == nil {
		return
	}
	cfg.JournalEnabled = c.enableJournal
	if c.journalRemoteDir != "" {
		cfg.JournalRemoteDir = c.journalRemoteDir
	}
	cfg.DatasetEnabled = c.enableDataset
	cfg.GuardrailsEnabled = c.enableGuardrails
	if c.guardrailProfile != "" {
		cfg.GuardrailProfile = c.guardrailProfile
	}
	cfg.AuditEnabled = c.enableAudit
	if c.auditFile != "" {
		cfg.AuditDir = c.auditFile
	}
	if c.auditSigningKeyFile != "" {
		cfg.AuditSigningKeyFile = c.auditSigningKeyFile
	}
	cfg.TracingEnabled = c.enableTracing
	if c.traceExporter != "" {
		cfg.TraceExporter = c.traceExporter
	}
	cfg.ShowbackEnabled = c.enableShowback
	// The flag defaults to the environment value, so this only changes the
	// list if --floating-ips was given. An empty flag turns the pool off.
	cfg.FloatingIPs = splitList(c.floatingIPsFlag)
	cfg.MultiArrayEnabled = c.enableMultiArray
	cfg.PolicyIfMatchVerified = c.policyIfMatchVerified
}
