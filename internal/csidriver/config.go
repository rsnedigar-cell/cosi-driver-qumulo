// Package csidriver implements dynamic Qumulo NFS and SMB volumes through
// the Kubernetes Container Storage Interface. It intentionally lives beside,
// rather than inside, the COSI driver because COSI only models object stores.
package csidriver

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

const (
	DefaultDriverName     = "file.qumulo.com"
	DefaultControllerAddr = "unix:///csi/csi.sock"
	DefaultNodeAddr       = "unix:///csi/csi.sock"
	DefaultRESTPort       = "8000"
	DefaultBasePath       = "/k8s-volumes"
	DefaultVersionFloor   = "7.2.0"
	// DefaultRestoreTimeout bounds one in-process snapshot restore job. The
	// job is detached from individual CreateVolume RPC deadlines so that the
	// provisioner's retries join it instead of restarting the copy.
	DefaultRestoreTimeout = 2 * time.Hour
)

// Config is process-level CSI configuration. A deployment is deliberately
// bound to one Qumulo endpoint; accepting endpoints from arbitrary PV handles
// would turn controller and node pods into SSRF/mount proxies.
type Config struct {
	Name                   string
	Version                string
	Address                string
	Mode                   string
	NodeID                 string
	Endpoint               string
	DataServer             string
	RESTPort               string
	BasePath               string
	VersionFloor           string
	CredentialsDir         string
	CAFile                 string
	InsecureSkipTLSVerify  bool
	DefaultAllowedNetworks []string
	// FloatingIPs optionally constrains published data-plane endpoints to a
	// fixed pool. The selected address is signed into every volume handle.
	FloatingIPs        []string
	StateDir           string
	KubeletRoot        string
	HandleKeyFile      string
	HandleKey          []byte
	HandleKeyID        string
	HandleVerifyPubKey []byte
	// HandleVerifyPubKeyExplicit records whether HandleVerifyPubKey came
	// from operator configuration (env/flag/file) rather than being derived
	// from HandleKey. An auto-derived key must never mask an HMAC mismatch.
	HandleVerifyPubKeyExplicit bool
	HandleVerifyPubKeyFile     string
	// HandleVerifyPubKeys contains the current plus overlapping previous/next
	// Ed25519 verification keys for public-key-only nodes. These are public
	// keys, never the HMAC secrets in HandleVerificationKeys.
	HandleVerifyPubKeys        [][]byte
	HandleVerifyPubKeyFiles    []string
	PreviousHandleKeyFile      string
	PreviousHandleKeyFiles     []string
	PreviousHandleKey          []byte
	PreviousHandleKeys         [][]byte
	PreviousHandleKeyID        string
	NextHandleKeyFile          string
	NextHandleKey              []byte
	NextHandleKeyID            string
	HandleVerificationKeys     [][]byte
	HandleVerificationKeyFiles []string
	HandleVerificationKeyIDs   []string
	// AllowUnverifiedNodeHandles is an explicit legacy-migration escape hatch
	// for node mounts whose volume handle predates cryptographic verification.
	// It is never enabled implicitly.
	AllowUnverifiedNodeHandles bool
	// MultiArrayEnabled requires an explicit trusted array registry. Registry
	// entries contain no credentials; per-request Secrets remain bound to the
	// authorized endpoint selected from this registry.
	MultiArrayEnabled bool
	TrustedArrays     []TrustedArray
	DebugReflection   bool
	MetricsAddress    string
	// Enterprise modules are independently opt-in. Remote journaling uses the
	// Qumulo filesystem so controller replicas recover the same intents; the
	// remaining durable paths must be on persistent, private volumes supplied
	// by the deployment.
	// JournalEnabled opts into a durable local intent journal below StateDir.
	// JournalRemoteDir, when set, selects the existing remote journal instead.
	JournalEnabled        bool
	JournalRemoteDir      string
	DatasetEnabled        bool
	DatasetStateDir       string
	GuardrailsEnabled     bool
	GuardrailProfile      string
	AuditEnabled          bool
	AuditDir              string
	AuditSigningKeyFile   string
	TracingEnabled        bool
	TraceExporter         string
	ShowbackEnabled       bool
	CapacityProbeEnabled  bool
	PolicyIfMatchVerified bool
	// SnapshotsEnabled gates CSI snapshot support as one unit: capability
	// advertisement, CreateSnapshot, ListSnapshots and restore from a snapshot.
	// DeleteSnapshot stays available so snapshots taken while enabled can still
	// be removed after disabling, and the snapshot guard in DeleteVolume always
	// runs because those snapshots outlive the setting.
	SnapshotsEnabled bool
	// RestoreTimeout bounds a background snapshot restore job.
	RestoreTimeout time.Duration
	// handleVerifyPubKeyDerived distinguishes a key derived by this package
	// from one supplied directly in a Config literal.
	handleVerifyPubKeyDerived bool
	// configErrors records unparsable environment values for Validate.
	configErrors []string
}

func ConfigFromEnv(version string) Config {
	endpoint := strings.TrimSpace(os.Getenv("QUMULO_ENDPOINT"))
	dataServer := strings.TrimSpace(os.Getenv("QUMULO_DATA_SERVER"))
	if dataServer == "" {
		dataServer = endpointHost(endpoint)
	}
	mode := firstEnv("QUMULO_CSI_MODE", "controller")
	handleKeyFile := strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_KEY_FILE"))
	if mode != "node" && handleKeyFile == "" {
		handleKeyFile = "/etc/qumulo/handle-key/key"
	}
	var handleKey []byte
	if raw := strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_KEY")); raw != "" {
		handleKey = []byte(raw)
	}
	var nextHandleKey []byte
	if raw := strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_NEXT_KEY")); raw != "" {
		nextHandleKey = []byte(raw)
	}
	var previousHandleKey []byte
	var extraPreviousHandleKeys [][]byte
	if raw := os.Getenv("QUMULO_CSI_HANDLE_PREVIOUS_KEY"); strings.TrimSpace(raw) != "" {
		previousKeys := splitList(raw)
		if len(previousKeys) > 0 {
			previousHandleKey = []byte(previousKeys[0])
			for _, key := range previousKeys[1:] {
				extraPreviousHandleKeys = append(extraPreviousHandleKeys, []byte(key))
			}
		}
	}
	previousKeyFiles := splitList(os.Getenv("QUMULO_CSI_HANDLE_PREVIOUS_KEY_FILE"))
	previousKeyFile := ""
	if len(previousKeyFiles) > 0 {
		previousKeyFile = previousKeyFiles[0]
	}
	cfg := Config{
		Name:                       firstEnv("QUMULO_CSI_DRIVER_NAME", DefaultDriverName),
		Version:                    version,
		Address:                    firstEnv("CSI_ENDPOINT", DefaultControllerAddr),
		Mode:                       mode,
		NodeID:                     strings.TrimSpace(os.Getenv("NODE_ID")),
		Endpoint:                   endpoint,
		DataServer:                 dataServer,
		RESTPort:                   firstEnv("QUMULO_REST_PORT", DefaultRESTPort),
		BasePath:                   firstEnv("QUMULO_CSI_BASE_PATH", DefaultBasePath),
		VersionFloor:               firstEnv("QUMULO_VERSION_FLOOR", DefaultVersionFloor),
		CredentialsDir:             firstEnv("QUMULO_CREDENTIALS_DIR", "/etc/qumulo/credentials"),
		CAFile:                     strings.TrimSpace(os.Getenv("QUMULO_CA_FILE")),
		InsecureSkipTLSVerify:      envBool("QUMULO_INSECURE_SKIP_TLS_VERIFY", false),
		DefaultAllowedNetworks:     splitList(os.Getenv("QUMULO_CSI_ALLOWED_NETWORKS")),
		FloatingIPs:                splitList(os.Getenv("QUMULO_CSI_FLOATING_IPS")),
		StateDir:                   firstEnv("QUMULO_CSI_STATE_DIR", "/var/lib/qumulo-csi"),
		KubeletRoot:                firstEnv("KUBELET_ROOT_DIR", "/var/lib/kubelet"),
		HandleKeyFile:              handleKeyFile,
		HandleKey:                  handleKey,
		HandleKeyID:                strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_KEY_ID")),
		HandleVerifyPubKey:         []byte(strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY"))),
		HandleVerifyPubKeyFile:     strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE")),
		PreviousHandleKeyFile:      previousKeyFile,
		PreviousHandleKeyFiles:     previousKeyFiles,
		PreviousHandleKey:          previousHandleKey,
		PreviousHandleKeys:         extraPreviousHandleKeys,
		PreviousHandleKeyID:        strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_PREVIOUS_KEY_ID")),
		NextHandleKeyFile:          strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_NEXT_KEY_FILE")),
		NextHandleKey:              nextHandleKey,
		NextHandleKeyID:            strings.TrimSpace(os.Getenv("QUMULO_CSI_HANDLE_NEXT_KEY_ID")),
		HandleVerificationKeyFiles: splitList(os.Getenv("QUMULO_CSI_HANDLE_VERIFICATION_KEY_FILES")),
		HandleVerifyPubKeyFiles:    splitList(os.Getenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILES")),
		AllowUnverifiedNodeHandles: envBool("QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES", false),
		MultiArrayEnabled:          envBool("QUMULO_CSI_ENABLE_MULTI_ARRAY", false),
		DebugReflection:            envBool("QUMULO_CSI_DEBUG_REFLECTION", false),
		MetricsAddress:             strings.TrimSpace(os.Getenv("QUMULO_CSI_METRICS_ADDRESS")),
		JournalEnabled:             envBool("QUMULO_CSI_ENABLE_JOURNAL", false),
		JournalRemoteDir:           strings.TrimSpace(os.Getenv("QUMULO_CSI_JOURNAL_REMOTE_DIR")),
		DatasetEnabled:             envBool("QUMULO_CSI_ENABLE_DATASET", false),
		DatasetStateDir:            strings.TrimSpace(os.Getenv("QUMULO_CSI_DATASET_STATE_DIR")),
		GuardrailsEnabled:          envBool("QUMULO_CSI_ENABLE_GUARDRAILS", false),
		GuardrailProfile:           firstEnv("QUMULO_CSI_GUARDRAIL_PROFILE", "standard"),
		AuditEnabled:               envBool("QUMULO_CSI_ENABLE_AUDIT", false),
		AuditDir:                   firstEnv("QUMULO_CSI_AUDIT_DIR", strings.TrimSpace(os.Getenv("QUMULO_CSI_AUDIT_FILE"))),
		AuditSigningKeyFile:        strings.TrimSpace(os.Getenv("QUMULO_CSI_AUDIT_SIGNING_KEY_FILE")),
		TracingEnabled:             envBool("QUMULO_CSI_ENABLE_TRACING", false),
		TraceExporter:              firstEnv("QUMULO_CSI_TRACE_EXPORTER", "otlp"),
		ShowbackEnabled:            envBool("QUMULO_CSI_ENABLE_SHOWBACK", false),
		CapacityProbeEnabled:       envBool("QUMULO_CSI_ENABLE_CAPACITY", true),
		PolicyIfMatchVerified:      envBool("QUMULO_POLICY_IF_MATCH_VERIFIED", false),
		RestoreTimeout:             DefaultRestoreTimeout,
	}
	if auditDirEnv, auditFileEnv := strings.TrimSpace(os.Getenv("QUMULO_CSI_AUDIT_DIR")), strings.TrimSpace(os.Getenv("QUMULO_CSI_AUDIT_FILE")); auditDirEnv != "" && auditFileEnv != "" && path.Clean(auditDirEnv) != path.Clean(auditFileEnv) {
		cfg.configErrors = append(cfg.configErrors, "QUMULO_CSI_AUDIT_DIR and QUMULO_CSI_AUDIT_FILE are conflicting; set one or identical paths")
	}
	registryJSON := strings.TrimSpace(os.Getenv("QUMULO_CSI_TRUSTED_ARRAYS"))
	registryFile := strings.TrimSpace(os.Getenv("QUMULO_CSI_TRUSTED_ARRAYS_FILE"))
	if registryJSON != "" && registryFile != "" {
		cfg.configErrors = append(cfg.configErrors, "QUMULO_CSI_TRUSTED_ARRAYS and QUMULO_CSI_TRUSTED_ARRAYS_FILE are mutually exclusive")
	}
	if registryFile != "" {
		raw, err := os.ReadFile(registryFile)
		if err != nil {
			cfg.configErrors = append(cfg.configErrors, fmt.Sprintf("read QUMULO_CSI_TRUSTED_ARRAYS_FILE: %v", err))
		} else {
			registryJSON = string(raw)
		}
	}
	if registryJSON != "" {
		arrays, err := parseTrustedArrays([]byte(registryJSON))
		if err != nil {
			cfg.configErrors = append(cfg.configErrors, err.Error())
		} else {
			cfg.TrustedArrays = arrays
		}
	}
	for _, raw := range splitList(os.Getenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEYS")) {
		pub, err := parseHandleVerifyPubKey([]byte(raw))
		if err != nil {
			cfg.configErrors = append(cfg.configErrors, fmt.Sprintf("QUMULO_CSI_HANDLE_VERIFY_PUBKEYS: %v", err))
			continue
		}
		cfg.HandleVerifyPubKeys = append(cfg.HandleVerifyPubKeys, pub)
	}
	for _, key := range []string{
		"QUMULO_CSI_ENABLE_JOURNAL", "QUMULO_CSI_ENABLE_DATASET", "QUMULO_CSI_ENABLE_GUARDRAILS",
		"QUMULO_CSI_ENABLE_AUDIT", "QUMULO_CSI_ENABLE_TRACING",
		"QUMULO_CSI_ENABLE_SHOWBACK", "QUMULO_CSI_ENABLE_CAPACITY", "QUMULO_POLICY_IF_MATCH_VERIFIED", "QUMULO_CSI_ENABLE_MULTI_ARRAY",
	} {
		if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
			if _, err := strconv.ParseBool(raw); err != nil {
				cfg.configErrors = append(cfg.configErrors, fmt.Sprintf("%s %q is not a boolean", key, raw))
			}
		}
	}
	if len(cfg.HandleVerifyPubKey) > 0 {
		cfg.HandleVerifyPubKeyExplicit = true
		pub, err := parseHandleVerifyPubKey(cfg.HandleVerifyPubKey)
		if err != nil {
			cfg.configErrors = append(cfg.configErrors, err.Error())
		} else {
			cfg.HandleVerifyPubKey = pub
		}
	}
	if len(cfg.HandleVerifyPubKey) == 0 && cfg.HandleVerifyPubKeyFile == "" && len(cfg.HandleKey) >= 32 {
		cfg.HandleVerifyPubKey = deriveHandleVerifyPublicKey(cfg.HandleKey)
		cfg.handleVerifyPubKeyDerived = true
		cfg.HandleVerifyPubKeyExplicit = false
	}
	if raw := strings.TrimSpace(os.Getenv("QUMULO_CSI_SNAPSHOTS_ENABLED")); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			cfg.configErrors = append(cfg.configErrors, fmt.Sprintf("QUMULO_CSI_SNAPSHOTS_ENABLED %q is not a boolean", raw))
		}
		cfg.SnapshotsEnabled = enabled
	}
	if raw := strings.TrimSpace(os.Getenv("QUMULO_CSI_RESTORE_TIMEOUT")); raw != "" {
		timeout, err := time.ParseDuration(raw)
		if err != nil {
			cfg.configErrors = append(cfg.configErrors, fmt.Sprintf("QUMULO_CSI_RESTORE_TIMEOUT %q is not a duration", raw))
		}
		cfg.RestoreTimeout = timeout
	}
	if cfg.Mode == "node" {
		// Nodes verify signed handles against the endpoint and data server, but
		// never contact the REST API or provision directories and shares.
		cfg.BasePath = ""
		cfg.VersionFloor = ""
		cfg.CredentialsDir = ""
		cfg.CAFile = ""
		cfg.InsecureSkipTLSVerify = false
		cfg.DefaultAllowedNetworks = nil
		cfg.SnapshotsEnabled = false
		cfg.JournalEnabled = false
		cfg.JournalRemoteDir = ""
		cfg.DatasetEnabled = false
		cfg.CapacityProbeEnabled = false
		cfg.GuardrailsEnabled = false
		cfg.AuditEnabled = false
		cfg.PolicyIfMatchVerified = false
	}
	return cfg
}

// LoadHandleKey loads the active signing key and any verify-only previous keys
// used to authenticate opaque CSI volume handles. Controller pods require an
// active key; node pods can run without one (verifying only when a key is
// explicitly supplied for a legacy deployment). Keeping these keys in a
// dedicated Secret lets nodes authenticate handles without receiving Qumulo
// administrative credentials.
func (c *Config) LoadHandleKey() error {
	nodeMode := c.Mode == "node"
	load := func(file string) ([]byte, error) {
		if file == "" {
			if nodeMode {
				return nil, nil
			}
			return nil, fmt.Errorf("CSI handle signing key file is required")
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			if nodeMode && errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("read CSI handle key: %w", err)
		}
		raw = []byte(strings.TrimSpace(string(raw)))
		if len(raw) == 0 && nodeMode {
			return nil, nil
		}
		if len(raw) < 32 {
			return nil, fmt.Errorf("CSI handle key must contain at least 32 bytes")
		}
		return append([]byte(nil), raw...), nil
	}
	if len(c.HandleKey) == 0 {
		if c.HandleKeyFile != "" {
			key, err := load(c.HandleKeyFile)
			if err != nil {
				return err
			}
			if len(key) >= 32 {
				c.HandleKey = key
			}
		} else if c.Mode != "node" {
			return fmt.Errorf("CSI handle signing key file is required")
		}
	} else if len(c.HandleKey) < 32 {
		return fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if len(c.PreviousHandleKey) > 0 && len(c.PreviousHandleKey) < 32 {
		return fmt.Errorf("CSI previous handle key must contain at least 32 bytes")
	}
	seenFiles := map[string]bool{}
	for _, file := range append([]string{c.PreviousHandleKeyFile}, c.PreviousHandleKeyFiles...) {
		if file == "" || seenFiles[file] {
			continue
		}
		seenFiles[file] = true
		key, err := load(file)
		if err != nil {
			return err
		}
		if len(key) < 32 {
			continue
		}
		if len(c.PreviousHandleKey) == 0 {
			c.PreviousHandleKey = key
			continue
		}
		if string(c.PreviousHandleKey) != string(key) {
			addUniqueHandleKey(&c.PreviousHandleKeys, key)
		}
	}
	for _, file := range c.HandleVerificationKeyFiles {
		key, err := load(file)
		if err != nil {
			return err
		}
		if len(key) >= 32 {
			addUniqueHandleKey(&c.HandleVerificationKeys, key)
		}
	}
	for _, key := range c.PreviousHandleKeys {
		if len(key) < 32 {
			return fmt.Errorf("CSI previous handle verification key must contain at least 32 bytes")
		}
	}
	for _, key := range c.HandleVerificationKeys {
		if len(key) < 32 {
			return fmt.Errorf("CSI handle verification key must contain at least 32 bytes")
		}
	}
	if len(c.NextHandleKey) == 0 && c.NextHandleKeyFile != "" {
		key, err := load(c.NextHandleKeyFile)
		if err != nil {
			return err
		}
		if len(key) >= 32 {
			c.NextHandleKey = key
		}
	}
	if len(c.NextHandleKey) > 0 && len(c.NextHandleKey) < 32 {
		return fmt.Errorf("CSI next handle key must contain at least 32 bytes")
	}
	for _, file := range c.HandleVerifyPubKeyFiles {
		raw, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read CSI handle verification public key ring: %w", err)
		}
		pub, err := parseHandleVerifyPubKey(raw)
		if err != nil {
			return fmt.Errorf("CSI handle verification public key ring: %w", err)
		}
		addUniqueHandleKey(&c.HandleVerifyPubKeys, pub)
	}
	if len(c.HandleVerifyPubKey) == 0 && c.HandleVerifyPubKeyFile != "" {
		raw, err := os.ReadFile(c.HandleVerifyPubKeyFile)
		if err != nil {
			if !(nodeMode && errors.Is(err, os.ErrNotExist)) {
				return fmt.Errorf("read CSI handle verification public key: %w", err)
			}
		} else if len(raw) == 32 || strings.TrimSpace(string(raw)) != "" {
			pub, err := parseHandleVerifyPubKey(raw)
			if err != nil {
				return err
			}
			c.HandleVerifyPubKey = pub
			c.HandleVerifyPubKeyExplicit = true
			c.handleVerifyPubKeyDerived = false
		}
	}
	if len(c.HandleVerifyPubKey) > 0 {
		if !c.handleVerifyPubKeyDerived || !bytes.Equal(c.HandleVerifyPubKey, deriveHandleVerifyPublicKey(c.HandleKey)) {
			c.HandleVerifyPubKeyExplicit = true
		}
		pub, err := parseHandleVerifyPubKey(c.HandleVerifyPubKey)
		if err != nil {
			return err
		}
		c.HandleVerifyPubKey = pub
	} else if len(c.HandleKey) >= 32 {
		c.HandleVerifyPubKey = deriveHandleVerifyPublicKey(c.HandleKey)
		c.handleVerifyPubKeyDerived = true
		c.HandleVerifyPubKeyExplicit = false
	}
	if len(c.HandleKey) >= 32 {
		rememberHandleKeyID(c.HandleKey, c.HandleKeyID)
	}
	return nil
}

func addUniqueHandleKey(dst *[][]byte, key []byte) {
	for _, existing := range *dst {
		if string(existing) == string(key) {
			return
		}
	}
	*dst = append(*dst, append([]byte(nil), key...))
}

// Validate normalizes and validates the process-level trust boundary before
// the gRPC socket becomes available.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("CSI driver name is required")
	}
	if c.Mode != "controller" && c.Mode != "node" && c.Mode != "all" {
		return fmt.Errorf("invalid CSI service mode %q", c.Mode)
	}
	if len(c.configErrors) > 0 {
		return fmt.Errorf("invalid CSI configuration: %s", strings.Join(c.configErrors, "; "))
	}
	if c.MultiArrayEnabled && c.AllowUnverifiedNodeHandles {
		return fmt.Errorf("QUMULO_CSI_ENABLE_MULTI_ARRAY cannot be combined with QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES")
	}
	if !c.MultiArrayEnabled && len(c.TrustedArrays) > 0 {
		return fmt.Errorf("trusted array registry requires QUMULO_CSI_ENABLE_MULTI_ARRAY=true")
	}
	if c.MultiArrayEnabled {
		if err := validateTrustedArrays(c.TrustedArrays); err != nil {
			return err
		}
		if c.SnapshotsEnabled {
			for _, array := range c.TrustedArrays {
				for _, tenant := range array.Tenants {
					if tenant == "*" {
						return fmt.Errorf("multi-array snapshots require explicit tenant namespaces in QUMULO_CSI_TRUSTED_ARRAYS; wildcard tenants cannot be recovered from compact qs3 IDs")
					}
				}
			}
		}
	}
	if len(c.FloatingIPs) > 0 {
		if c.MultiArrayEnabled {
			return fmt.Errorf("QUMULO_CSI_FLOATING_IPS currently requires single-array mode; configure floating addresses in each trusted array's dataServers instead")
		}
		if c.Mode != "node" && strings.TrimSpace(c.StateDir) == "" {
			return fmt.Errorf("QUMULO_CSI_FLOATING_IPS requires a persistent QUMULO_CSI_STATE_DIR on controllers")
		}
		if _, err := NewFloatingIPSelector(c.FloatingIPs); err != nil {
			return fmt.Errorf("QUMULO_CSI_FLOATING_IPS: %w", err)
		}
	}
	if c.RestoreTimeout == 0 {
		c.RestoreTimeout = DefaultRestoreTimeout
	}
	if c.RestoreTimeout < time.Minute {
		return fmt.Errorf("snapshot restore timeout %s must be at least one minute", c.RestoreTimeout)
	}
	if c.Mode == "node" {
		c.BasePath = ""
		c.VersionFloor = ""
		c.CredentialsDir = ""
		c.CAFile = ""
		c.InsecureSkipTLSVerify = false
		c.DefaultAllowedNetworks = nil
		c.SnapshotsEnabled = false
		c.JournalEnabled = false
		c.JournalRemoteDir = ""
		c.DatasetEnabled = false
		c.CapacityProbeEnabled = false
		c.GuardrailsEnabled = false
		c.AuditEnabled = false
		c.PolicyIfMatchVerified = false
	}
	if c.Mode != "node" {
		if len(c.HandleKey) < 32 {
			return fmt.Errorf("CSI handle signing key is unavailable")
		}
	} else if len(c.HandleKey) > 0 && len(c.HandleKey) < 32 {
		return fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if len(c.PreviousHandleKey) > 0 && len(c.PreviousHandleKey) < 32 {
		return fmt.Errorf("CSI previous handle key must contain at least 32 bytes")
	}
	for _, key := range c.PreviousHandleKeys {
		if len(key) < 32 {
			return fmt.Errorf("CSI previous handle verification key must contain at least 32 bytes")
		}
	}
	for _, key := range c.HandleVerificationKeys {
		if len(key) < 32 {
			return fmt.Errorf("CSI handle verification key must contain at least 32 bytes")
		}
	}
	if len(c.NextHandleKey) > 0 && len(c.NextHandleKey) < 32 {
		return fmt.Errorf("CSI next handle key must contain at least 32 bytes")
	}
	if err := validateHandleKeyID(c.NextHandleKeyID); err != nil {
		return fmt.Errorf("CSI next handle key ID: %w", err)
	}
	if len(c.HandleVerifyPubKey) > 0 {
		if !c.handleVerifyPubKeyDerived || !bytes.Equal(c.HandleVerifyPubKey, deriveHandleVerifyPublicKey(c.HandleKey)) {
			c.HandleVerifyPubKeyExplicit = true
		}
		pub, err := parseHandleVerifyPubKey(c.HandleVerifyPubKey)
		if err != nil {
			return fmt.Errorf("CSI handle verification public key: %w", err)
		}
		c.HandleVerifyPubKey = pub
	} else if len(c.HandleKey) >= 32 {
		c.HandleVerifyPubKey = deriveHandleVerifyPublicKey(c.HandleKey)
		c.handleVerifyPubKeyDerived = true
		c.HandleVerifyPubKeyExplicit = false
	}
	if err := validateHandleKeyID(c.HandleKeyID); err != nil {
		return fmt.Errorf("CSI handle key ID: %w", err)
	}
	if err := validateHandleKeyID(c.PreviousHandleKeyID); err != nil {
		return fmt.Errorf("CSI previous handle key ID: %w", err)
	}
	if len(c.HandleVerificationKeyIDs) > len(c.HandleVerificationKeys) {
		return fmt.Errorf("CSI handle verification key IDs exceed verification keys")
	}
	for _, id := range c.HandleVerificationKeyIDs {
		if err := validateHandleKeyID(id); err != nil {
			return fmt.Errorf("CSI handle verification key ID: %w", err)
		}
	}
	for _, pub := range c.HandleVerifyPubKeys {
		if _, err := parseHandleVerifyPubKey(pub); err != nil {
			return fmt.Errorf("CSI handle verification public key ring: %w", err)
		}
	}
	if len(c.HandleKey) >= 32 {
		rememberHandleKeyID(c.HandleKey, c.HandleKeyID)
	}
	if _, _, err := parseCSIAddress(c.Address); err != nil {
		return err
	}
	portEndpoint := c.Endpoint
	if c.MultiArrayEnabled && strings.TrimSpace(portEndpoint) == "" {
		portEndpoint = "https://qumulo.example.com"
	}
	port, err := configuredRESTPort(portEndpoint, c.RESTPort)
	if err != nil {
		return err
	}
	c.RESTPort = port
	if strings.TrimSpace(c.DataServer) == "" && !c.MultiArrayEnabled {
		c.DataServer = endpointHost(c.Endpoint)
	}
	if strings.TrimSpace(c.DataServer) != "" {
		if err := validateDataServer(c.DataServer); err != nil {
			return err
		}
	}
	if c.Mode != "node" {
		c.BasePath = path.Clean(strings.TrimSpace(c.BasePath))
		if !strings.HasPrefix(c.BasePath, "/") || c.BasePath == "/" {
			return fmt.Errorf("CSI base path must be an absolute non-root path")
		}
		if err := validateNetworkRules(c.DefaultAllowedNetworks); err != nil {
			return err
		}
	}
	if (c.Mode == "node" || c.Mode == "all") && strings.TrimSpace(c.NodeID) == "" {
		return fmt.Errorf("node ID is required in node mode")
	}
	if c.Mode == "node" || c.Mode == "all" {
		kubeletRoot, stateDir := path.Clean(c.KubeletRoot), path.Clean(c.StateDir)
		if !strings.HasPrefix(kubeletRoot, "/") || kubeletRoot == "/" || !strings.HasPrefix(stateDir, "/") || stateDir == "/" {
			return fmt.Errorf("kubelet root and CSI state directory must be absolute, non-root Linux paths")
		}
	}
	if c.JournalEnabled && c.JournalRemoteDir == "" {
		stateDir := path.Clean(strings.TrimSpace(c.StateDir))
		if !strings.HasPrefix(stateDir, "/") || stateDir == "/" {
			return fmt.Errorf("QUMULO_CSI_ENABLE_JOURNAL requires an absolute, non-root persistent QUMULO_CSI_STATE_DIR")
		}
		c.StateDir = stateDir
	}
	if c.JournalRemoteDir != "" {
		journalDir, err := validatedVolumePath("QUMULO_CSI_JOURNAL_REMOTE_DIR", c.JournalRemoteDir, false)
		if err != nil {
			return err
		}
		c.JournalRemoteDir = journalDir
		if !c.PolicyIfMatchVerified {
			return fmt.Errorf("remote CSI journaling requires QUMULO_POLICY_IF_MATCH_VERIFIED=true after qualifying conditional writes on the exact Core build")
		}
	}
	if c.DatasetEnabled {
		if c.DatasetStateDir == "" {
			c.DatasetStateDir = path.Join(c.StateDir, "dataset-bindings")
		}
		stateDir := path.Clean(strings.TrimSpace(c.DatasetStateDir))
		if !strings.HasPrefix(stateDir, "/") || stateDir == "/" {
			return fmt.Errorf("QUMULO_CSI_DATASET_STATE_DIR must be an absolute, non-root persistent path")
		}
		c.DatasetStateDir = stateDir
	}
	c.TraceExporter = strings.ToLower(strings.TrimSpace(c.TraceExporter))
	if c.TracingEnabled {
		switch c.TraceExporter {
		case "", "otlp":
			c.TraceExporter = "otlp"
		case "memory":
		default:
			return fmt.Errorf("QUMULO_CSI_TRACE_EXPORTER must be otlp or memory when tracing is enabled")
		}
	}
	if c.GuardrailsEnabled {
		if strings.TrimSpace(c.GuardrailProfile) == "" {
			c.GuardrailProfile = "standard"
		}
		profile, ok := policy.BuiltinProfile(c.GuardrailProfile)
		if !ok {
			return fmt.Errorf("QUMULO_CSI_GUARDRAIL_PROFILE %q is not a built-in compliance profile", c.GuardrailProfile)
		}
		if (profile.RequireSignedAudit || profile.AuditFailClosed) && !c.AuditEnabled {
			return fmt.Errorf("guardrail profile %q requires QUMULO_CSI_ENABLE_AUDIT=true", c.GuardrailProfile)
		}
	}
	if c.AuditEnabled {
		if strings.TrimSpace(c.AuditDir) == "" || strings.TrimSpace(c.AuditSigningKeyFile) == "" {
			return fmt.Errorf("QUMULO_CSI_ENABLE_AUDIT requires QUMULO_CSI_AUDIT_DIR and QUMULO_CSI_AUDIT_SIGNING_KEY_FILE")
		}
		auditDir := path.Clean(strings.TrimSpace(c.AuditDir))
		if !strings.HasPrefix(auditDir, "/") || auditDir == "/" {
			return fmt.Errorf("QUMULO_CSI_AUDIT_DIR must be an absolute, non-root persistent path")
		}
		c.AuditDir = auditDir
	}
	return nil
}

type protocol string

const (
	protocolNFS protocol = "nfs"
	protocolSMB protocol = "smb"
)

type volumeOptions struct {
	OriginalDirectoryID string
	RequestName         string
	Parameters          map[string]string
	Protocol            protocol
	Endpoint            string
	Server              string
	RESTPort            string
	ArrayID             string
	TenantID            string
	FSPath              string
	ResourceName        string
	// MountPath is the single per-PVC subdirectory below ResourceName when
	// provisioningMode=shared-subdir. Empty preserves per-volume exports.
	MountPath            string
	SharedResourceName   string
	DirectoryMode        string
	AllowedNetworks      []string
	AllowAllHosts        bool
	QuotaEnabled         bool
	DeleteData           bool
	NFSExportPath        string
	NFSRequirePrivileged bool
	NFSVersion           string
	NFSRootSquash        bool
	NFSAnonymousUID      string
	NFSAnonymousGID      string
	SMBRequireEncryption bool
	SMBAccessBasedEnum   bool
	SMBAllowAllUsers     bool
	SMBTrustee           qumulo.Identity
	// Namespace and NamespaceUID bind an optional resolved identity to the
	// immutable claim and signed handle. Identity is runtime-only plan data.
	Namespace    string
	NamespaceUID string
	// ShowbackNamespace only attributes metrics. It is signed into the handle
	// so that later RPCs can attribute the volume too, but it is not part of
	// the immutable claim: turning showback on or off must not make the retry
	// of an unfinished CreateVolume look like a different request.
	ShowbackNamespace string
	Identity          *MountIdentityPlan
	SMBFileMode       string
	RequestedCapacity int64
	CapacityLimit     int64
	// ContentSource is the canonical snapshot identity of a restore request.
	// It is part of the immutable specification fingerprint, so a retry with
	// a different (or no) source conflicts before any mutation. Nil keeps the
	// legacy fingerprint of plain volumes unchanged.
	ContentSource *contentSourceSpec
	// RestorePending reports, or requests, a claim whose restored content is
	// not yet verified. Such a claim is never returned as a usable volume.
	RestorePending bool
	LegacyPending  bool // preview build already exported unverified data
}

// handleNamespace returns the namespace fields of the volume handle: the
// resolved identity or, without one, the showback attribution.
func (o volumeOptions) handleNamespace() (namespace, uid string) {
	if o.Namespace == "" && o.ShowbackNamespace != "" {
		return o.ShowbackNamespace, legacyNamespaceUID(o.ShowbackNamespace)
	}
	return o.Namespace, o.NamespaceUID
}

var modePattern = regexp.MustCompile(`^0[0-7]{3}$`)

var volumeParameterKeys = map[string]struct{}{
	"protocol": {}, "endpoint": {}, "basePath": {}, "provisioningMode": {},
	"allowedNetworks": {}, "allowAllHosts": {}, "directoryMode": {},
	"quotaEnabled": {}, "deleteData": {}, "tenantID": {},
	"nfsVersion": {}, "nfsExportPrefix": {}, "nfsRequirePrivilegedPort": {},
	"nfsRootSquash": {}, "nfsAnonymousUID": {}, "nfsAnonymousGID": {},
	"smbRequireEncryption": {}, "smbAccessBasedEnumeration": {},
	"smbTrusteeAuthID": {}, "smbTrusteeDomain": {}, "smbTrusteeName": {},
	"allowAllSMBUsers": {},
}

// kubernetesReservedParameterPrefix marks parameters injected by Kubernetes
// CSI sidecars rather than written by the operator: secret references, and —
// when the external-provisioner runs with --extra-create-metadata — the
// pvc/name, pvc/namespace, and pv/name keys. They are never Qumulo volume
// options, so they are accepted and ignored instead of failing CreateVolume.
const kubernetesReservedParameterPrefix = "csi.storage.k8s.io/"

func parseVolumeOptions(cfg Config, name string, params map[string]string) (volumeOptions, error) {
	if len(cfg.HandleKey) >= 32 {
		rememberHandleKeyID(cfg.HandleKey, cfg.HandleKeyID)
	}
	for key := range params {
		if strings.HasPrefix(key, kubernetesReservedParameterPrefix) {
			continue
		}
		if _, ok := volumeParameterKeys[key]; !ok {
			return volumeOptions{}, fmt.Errorf("unknown CSI volume parameter %q", key)
		}
	}
	proto := protocol(strings.ToLower(strings.TrimSpace(params["protocol"])))
	if proto != protocolNFS && proto != protocolSMB {
		return volumeOptions{}, fmt.Errorf("parameter protocol must be nfs or smb")
	}
	arrayID, tenantID := "", ""
	if cfg.MultiArrayEnabled {
		array, tenant, err := cfg.selectTrustedArray(params)
		if err != nil {
			return volumeOptions{}, err
		}
		arrayID, tenantID = array.ArrayID, tenant
		cfg.Endpoint = array.Endpoint
		cfg.RESTPort = array.RESTPort
		cfg.DataServer = array.DataServers[0]
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return volumeOptions{}, fmt.Errorf("Qumulo endpoint is required")
	}
	restPort, err := configuredRESTPort(cfg.Endpoint, cfg.RESTPort)
	if err != nil {
		return volumeOptions{}, err
	}
	if supplied := strings.TrimSpace(params["endpoint"]); supplied != "" {
		suppliedPort, suppliedErr := configuredRESTPort(supplied, restPort)
		if suppliedErr != nil {
			return volumeOptions{}, fmt.Errorf("parameter endpoint %q is invalid: %w", supplied, suppliedErr)
		}
		if !sameEndpoint(supplied, cfg.Endpoint) || suppliedPort != restPort {
			return volumeOptions{}, fmt.Errorf("parameter endpoint %q does not match this driver's configured endpoint and REST port", supplied)
		}
	}

	resourceName := volumeResourceName(name)
	provisioningMode := strings.ToLower(strings.TrimSpace(params["provisioningMode"]))
	if provisioningMode == "" {
		provisioningMode = "per-volume"
	}
	if provisioningMode != "per-volume" && provisioningMode != "shared-subdir" {
		return volumeOptions{}, fmt.Errorf("provisioningMode must be per-volume or shared-subdir")
	}
	baseInput := cfg.BasePath
	if raw, ok := params["basePath"]; ok && raw != "" {
		baseInput = raw
	}
	base, err := validatedVolumePath("basePath", baseInput, false)
	if err != nil {
		return volumeOptions{}, err
	}

	for _, component := range strings.Split(strings.ToLower(base), "/") {
		if strings.HasPrefix(component, ".csi-restore-") || strings.HasPrefix(component, ".csi-snapshot-") {
			return volumeOptions{}, fmt.Errorf("basePath overlaps private CSI state")
		}
	}

	mode := strings.TrimSpace(params["directoryMode"])
	if mode == "" {
		mode = "0777"
	}
	if !modePattern.MatchString(mode) {
		return volumeOptions{}, fmt.Errorf("directoryMode %q must be a four-digit octal mode", mode)
	}

	allowAll, err := strictBool(params, "allowAllHosts", false)
	if err != nil {
		return volumeOptions{}, err
	}
	allowed := splitList(params["allowedNetworks"])
	if allowAll && len(allowed) > 0 {
		return volumeOptions{}, fmt.Errorf("allowAllHosts cannot be combined with allowedNetworks")
	}
	if len(allowed) == 0 && !allowAll {
		allowed = append([]string(nil), cfg.DefaultAllowedNetworks...)
	}
	if len(allowed) == 0 && !allowAll {
		return volumeOptions{}, fmt.Errorf("allowedNetworks is required; set allowAllHosts=true only for an intentionally public storage network")
	}
	if err := validateNetworkRules(allowed); err != nil {
		return volumeOptions{}, err
	}

	quota, err := strictBool(params, "quotaEnabled", true)
	if err != nil {
		return volumeOptions{}, err
	}
	deleteData, err := strictBool(params, "deleteData", true)
	if err != nil {
		return volumeOptions{}, err
	}
	requirePrivileged, err := strictBool(params, "nfsRequirePrivilegedPort", false)
	if err != nil {
		return volumeOptions{}, err
	}
	requireEncryption, err := strictBool(params, "smbRequireEncryption", true)
	if err != nil {
		return volumeOptions{}, err
	}
	accessBasedEnum, err := strictBool(params, "smbAccessBasedEnumeration", true)
	if err != nil {
		return volumeOptions{}, err
	}
	rootSquash, err := strictBool(params, "nfsRootSquash", true)
	if err != nil {
		return volumeOptions{}, err
	}
	allowAllSMBUsers, err := strictBool(params, "allowAllSMBUsers", false)
	if err != nil {
		return volumeOptions{}, err
	}

	if raw := strings.TrimSpace(params["tenantID"]); raw != "" {
		return volumeOptions{}, fmt.Errorf("tenantID requires Qumulo's preview v3 share APIs and is not supported by this stable v2 driver")
	}

	nfsPrefixInput := "/k8s"
	if raw, ok := params["nfsExportPrefix"]; ok && raw != "" {
		nfsPrefixInput = raw
	}
	nfsPrefix, err := validatedVolumePath("nfsExportPrefix", nfsPrefixInput, true)
	if err != nil {
		return volumeOptions{}, err
	}
	nfsVersion := strings.TrimSpace(params["nfsVersion"])
	if nfsVersion == "" {
		nfsVersion = "4.1"
	}
	if nfsVersion != "3" && nfsVersion != "4.1" {
		return volumeOptions{}, fmt.Errorf("nfsVersion %q is unsupported; use 3 or 4.1", nfsVersion)
	}
	anonymousUID := firstParameter(params, "nfsAnonymousUID", "65534")
	anonymousGID := firstParameter(params, "nfsAnonymousGID", "65534")
	if proto == protocolNFS && rootSquash {
		if _, err := strconv.ParseUint(anonymousUID, 10, 32); err != nil {
			return volumeOptions{}, fmt.Errorf("nfsAnonymousUID %q must be an unsigned 32-bit integer", anonymousUID)
		}
		if _, err := strconv.ParseUint(anonymousGID, 10, 32); err != nil {
			return volumeOptions{}, fmt.Errorf("nfsAnonymousGID %q must be an unsigned 32-bit integer", anonymousGID)
		}
	}

	var smbTrustee qumulo.Identity
	if proto == protocolSMB {
		authID := strings.TrimSpace(params["smbTrusteeAuthID"])
		domain := strings.TrimSpace(params["smbTrusteeDomain"])
		trusteeName := strings.TrimSpace(params["smbTrusteeName"])
		if strings.ContainsAny(authID+domain+trusteeName, "\x00\r\n") {
			return volumeOptions{}, fmt.Errorf("SMB trustee contains a control character")
		}
		if allowAllSMBUsers {
			if authID != "" || domain != "" || trusteeName != "" {
				return volumeOptions{}, fmt.Errorf("allowAllSMBUsers cannot be combined with an SMB trustee")
			}
			smbTrustee = qumulo.Identity{Domain: "WORLD", Name: "Everyone"}
		} else if authID != "" {
			if domain != "" || trusteeName != "" {
				return volumeOptions{}, fmt.Errorf("smbTrusteeAuthID cannot be combined with smbTrusteeDomain or smbTrusteeName")
			}
			smbTrustee = qumulo.Identity{AuthID: authID}
		} else {
			if domain == "" || trusteeName == "" {
				return volumeOptions{}, fmt.Errorf("SMB volumes require smbTrusteeAuthID or both smbTrusteeDomain and smbTrusteeName; use allowAllSMBUsers=true only for an intentionally shared identity boundary")
			}
			smbTrustee = qumulo.Identity{Domain: domain, Name: trusteeName}
		}
	}

	mountPath, sharedResourceName := "", ""
	if provisioningMode == "shared-subdir" {
		mountPath = resourceName
		sharedResourceName = "shared-" + volumeResourceName(base+"/"+string(proto))
	}

	server := strings.TrimSpace(cfg.DataServer)
	if server == "" {
		server = endpointHost(cfg.Endpoint)
	}
	if server == "" {
		return volumeOptions{}, fmt.Errorf("Qumulo data server is required")
	}
	if err := validateDataServer(server); err != nil {
		return volumeOptions{}, err
	}

	return volumeOptions{
		RequestName:          name,
		Parameters:           cloneStringMap(params),
		Protocol:             proto,
		Endpoint:             cfg.Endpoint,
		Server:               server,
		RESTPort:             restPort,
		ArrayID:              arrayID,
		TenantID:             tenantID,
		FSPath:               path.Join(base, string(proto), resourceName),
		ResourceName:         resourceName,
		MountPath:            mountPath,
		SharedResourceName:   sharedResourceName,
		DirectoryMode:        mode,
		AllowedNetworks:      allowed,
		AllowAllHosts:        allowAll,
		QuotaEnabled:         quota,
		DeleteData:           deleteData,
		NFSExportPath:        path.Join(nfsPrefix, firstNonEmpty(sharedResourceName, resourceName)),
		NFSRequirePrivileged: requirePrivileged,
		NFSVersion:           nfsVersion,
		NFSRootSquash:        rootSquash,
		NFSAnonymousUID:      anonymousUID,
		NFSAnonymousGID:      anonymousGID,
		SMBRequireEncryption: requireEncryption,
		SMBAccessBasedEnum:   accessBasedEnum,
		SMBAllowAllUsers:     allowAllSMBUsers,
		SMBTrustee:           smbTrustee,
	}, nil
}

func validatedVolumePath(name, value string, allowRoot bool) (string, error) {
	if value == "" || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%s %q must be a clean absolute POSIX path", name, value)
	}
	clean := path.Clean(value)
	if !strings.HasPrefix(value, "/") || clean != value || !allowRoot && clean == "/" {
		kind := "absolute"
		if !allowRoot {
			kind = "absolute non-root"
		}
		return "", fmt.Errorf("%s %q must be a clean %s POSIX path", name, value, kind)
	}
	return clean, nil
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}

func strictBool(params map[string]string, key string, def bool) (bool, error) {
	raw, ok := params[key]
	if !ok || strings.TrimSpace(raw) == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("parameter %s=%q is not a valid boolean", key, raw)
	}
	return b, nil
}

func validateNetworkRules(rules []string) error {
	for _, rule := range rules {
		if rule == "" || len(rule) > 255 || strings.ContainsAny(rule, "\x00\r\n\t ,") {
			return fmt.Errorf("invalid allowedNetworks entry %q", rule)
		}
	}
	return nil
}

func sameEndpoint(a, b string) bool {
	return strings.EqualFold(endpointHost(a), endpointHost(b))
}

// bracketBareIPv6Host brackets an unbracketed IPv6 literal so it can be
// passed to net.SplitHostPort or url.Parse without mistaking its final hex
// group for a port number. Hostnames, IPv4 literals and already-bracketed
// values are returned unchanged.
func bracketBareIPv6Host(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "[") {
		return raw
	}
	if ip := net.ParseIP(raw); ip != nil && strings.Contains(raw, ":") {
		return "[" + raw + "]"
	}
	return raw
}

func endpointHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	raw = strings.TrimRight(raw, "/")
	raw = bracketBareIPv6Host(raw)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(raw, "[]")
}

func configuredRESTPort(endpoint, fallback string) (string, error) {
	raw := strings.TrimSpace(endpoint)
	scheme := "https://"
	hostPart := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = raw[:i+3]
		hostPart = raw[i+3:]
	}
	trimmedHost, hasSlash := strings.CutSuffix(hostPart, "/")
	raw = scheme + bracketBareIPv6Host(trimmedHost)
	if hasSlash {
		raw += "/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid Qumulo endpoint %q", endpoint)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("Qumulo endpoint must use HTTPS")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("Qumulo endpoint must not contain credentials, a path, query, or fragment")
	}
	port := u.Port()
	if port == "" {
		port = strings.TrimSpace(fallback)
	}
	if port == "" {
		port = DefaultRESTPort
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", fmt.Errorf("Qumulo REST port %q is invalid", port)
	}
	return port, nil
}

func validateDataServer(server string) error {
	raw := strings.TrimSpace(server)
	if raw == "" || strings.ContainsAny(raw, "/\\\x00\r\n\t ") || strings.Contains(raw, "://") || strings.HasPrefix(raw, "-") {
		return fmt.Errorf("Qumulo data server %q is invalid", server)
	}
	host := strings.Trim(raw, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	if strings.Contains(host, ":") || len(host) > 253 {
		return fmt.Errorf("Qumulo data server %q must be a hostname or IP address without a port", server)
	}
	host = strings.TrimSuffix(host, ".")
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("Qumulo data server %q is invalid", server)
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return fmt.Errorf("Qumulo data server %q is invalid", server)
			}
		}
	}
	return nil
}

func splitList(raw string) []string {
	var out []string
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func firstEnv(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func firstParameter(params map[string]string, key, fallback string) string {
	if value := strings.TrimSpace(params[key]); value != "" {
		return value
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return b
}
