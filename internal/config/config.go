package config

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

const (
	DefaultCredentialsDir = "/etc/qumulo/credentials"
	EnvEndpoint           = "QUMULO_ENDPOINT"
	EnvRESTPort           = "QUMULO_REST_PORT"
	EnvS3Port             = "QUMULO_S3_PORT"
	EnvRegion             = "QUMULO_REGION"
	EnvBasePath           = "QUMULO_BASE_PATH"
	EnvVersionFloor       = "QUMULO_VERSION_FLOOR"
	EnvInsecureTLS        = "QUMULO_INSECURE_SKIP_TLS_VERIFY"
	EnvCAFile             = "QUMULO_CA_FILE"

	// EnvCredentialsSecretName / EnvCredentialsSecretNamespace configure a
	// driver-level credentials Secret. When set, every RPC — including the
	// IDs-only RevokeBucketAccess and a DeleteBucket without context — uses
	// it; class parameters may only repeat the same reference.
	EnvCredentialsSecretName      = "QUMULO_CREDENTIALS_SECRET_NAME"
	EnvCredentialsSecretNamespace = "QUMULO_CREDENTIALS_SECRET_NAMESPACE"
	// EnvPolicyIfMatchVerified records operator qualification of the exact Core build.
	EnvPolicyIfMatchVerified = "QUMULO_POLICY_IF_MATCH_VERIFIED"
	// EnvAllowUnconditionalPolicyWrites opts in to bucket-policy writes
	// without a usable ETag. Only for a single coordinated writer.
	EnvAllowUnconditionalPolicyWrites = "QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES"
	// EnvAllowTokenPasswordOverlap is a transition switch: a credential
	// source carrying both a token and username/password is rejected unless
	// this is true, in which case the token wins (with a warning).
	EnvAllowTokenPasswordOverlap = "QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP"
	// EnvEnableGRPCReflection exposes gRPC server reflection for debugging.
	EnvEnableGRPCReflection = "QUMULO_COSI_ENABLE_GRPC_REFLECTION"
	// EnvRequireDedicatedGrantKey makes a dedicated grant.key mandatory for
	// COSI grant replay records instead of deriving the wrapping key from
	// the Qumulo REST credential. Off by default for 0.2.0 upgrade
	// compatibility; new installations should enable it.
	EnvRequireDedicatedGrantKey = "QUMULO_COSI_REQUIRE_GRANT_KEY"

	// Enterprise COSI feature switches. All default off so an unchanged
	// deployment behaves exactly as before. The Helm chart and Kustomize base
	// expose the same names.
	EnvEnableGrantRotation   = "QUMULO_COSI_ENABLE_GRANT_ROTATION"
	EnvGrantRotationStateDir = "QUMULO_COSI_GRANT_ROTATION_STATE_DIR"
	EnvGrantRotationInterval = "QUMULO_COSI_GRANT_ROTATION_INTERVAL"
	EnvGrantSecretFileDir    = "QUMULO_COSI_GRANT_SECRET_FILE_DIR"
	EnvEnableGuardrails      = "QUMULO_COSI_ENABLE_GUARDRAILS"
	EnvGuardrailProfile      = "QUMULO_COSI_GUARDRAIL_PROFILE"
	EnvEnableAudit           = "QUMULO_COSI_ENABLE_AUDIT"
	EnvAuditFile             = "QUMULO_COSI_AUDIT_FILE"
	EnvAuditSigningKeyFile   = "QUMULO_COSI_AUDIT_SIGNING_KEY_FILE"
	EnvEnableTracing         = "QUMULO_COSI_ENABLE_TRACING"
	EnvTraceExporter         = "QUMULO_COSI_TRACE_EXPORTER"

	// Leader election switches. Election is off by default so CLI/local
	// runs work without a Kubernetes API server; the Helm chart turns it on
	// (replicas: 1 is still expected to be safe, but two replicas must never
	// write to Qumulo Core concurrently).
	EnvLeaderElection              = "QUMULO_LEADER_ELECTION"
	EnvLeaderElectionNamespace     = "QUMULO_LEADER_ELECTION_NAMESPACE"
	EnvLeaderElectionLeaseName     = "QUMULO_LEADER_ELECTION_LEASE_NAME"
	EnvLeaderElectionIdentity      = "QUMULO_LEADER_ELECTION_IDENTITY"
	EnvLeaderElectionLeaseDuration = "QUMULO_LEADER_ELECTION_LEASE_DURATION"
	EnvLeaderElectionRenewDeadline = "QUMULO_LEADER_ELECTION_RENEW_DEADLINE"
	EnvLeaderElectionRetryPeriod   = "QUMULO_LEADER_ELECTION_RETRY_PERIOD"
	DefaultLeaderElectionLeaseName = "cosi-driver-qumulo-leader"
)

// Defaults for leader-election timings. They match client-go's core
// controller defaults and satisfy LeaseDuration > RenewDeadline >
// RetryPeriod*JitterFactor (1.2).
// DefaultGrantRotationInterval is the maximum age of a stable primary COSI
// credential before the next idempotent grant reconciliation rotates it. The
// old credential remains valid for the separate delivery grace period.
const DefaultGrantRotationInterval = 30 * 24 * time.Hour

const (
	DefaultLeaderElectionLeaseDuration = 15 * time.Second
	DefaultLeaderElectionRenewDeadline = 10 * time.Second
	DefaultLeaderElectionRetryPeriod   = 2 * time.Second
)

// Typed configuration failures, mapped to gRPC codes with errors.Is.
var (
	// ErrInvalidParameter marks an invalid or conflicting class parameter.
	ErrInvalidParameter = errors.New("invalid class parameter")
	// ErrCredentials marks a missing, unreadable, or ambiguous credential
	// source.
	ErrCredentials = errors.New("qumulo credentials unavailable")
	// ErrTrust marks a missing, unreadable, or conflicting CA bundle.
	ErrTrust = errors.New("qumulo TLS trust configuration invalid")
	// ErrInvalidDriverConfig marks a malformed process-level setting (an
	// environment variable or flag), reported at startup.
	ErrInvalidDriverConfig = errors.New("invalid driver configuration")
)

// strictBoolEnvs are the boolean switches LoadFromEnv validates. FromEnv
// reads an unparsable value as false; LoadFromEnv rejects it, so a typo in
// an opt-in (or opt-out) is never silently ignored.
var strictBoolEnvs = []string{
	EnvPolicyIfMatchVerified,
	EnvInsecureTLS,
	EnvAllowUnconditionalPolicyWrites,
	EnvAllowTokenPasswordOverlap,
	EnvEnableGRPCReflection,
	EnvRequireDedicatedGrantKey,
	EnvEnableGrantRotation,
	EnvEnableGuardrails,
	EnvEnableAudit,
	EnvEnableTracing,
	EnvLeaderElection,
}

// strictDurationEnvs are the duration switches LoadFromEnv validates
// strictly: a set-but-unparsable value is a startup error, never a silent
// fall-back to the default timing.
var strictDurationEnvs = []string{
	EnvGrantRotationInterval,
	EnvLeaderElectionLeaseDuration,
	EnvLeaderElectionRenewDeadline,
	EnvLeaderElectionRetryPeriod,
}

// Credential key aliases accepted identically from a Secret and from a
// mounted credentials directory.
var (
	tokenKeys    = []string{"token", "accessToken", "bearer"}
	usernameKeys = []string{"username", "user"}
	passwordKeys = []string{"password"}
	caKeys       = []string{"ca.crt", "ca.pem"}
)

// Driver is process-level configuration.
type Driver struct {
	Name             string
	Address          string
	MetricsAddress   string
	DefaultEndpoint  string
	DefaultRESTPort  string
	DefaultS3Port    string
	DefaultRegion    string
	DefaultBasePath  string
	VersionFloor     string
	CredentialsDir   string
	InsecureSkipTLS  bool
	CAFile           string
	Kubeconfig       string
	SecretNamespaces []string // empty = driver's own namespace only
	DriverNamespace  string

	// CredentialsSecretName/Namespace select a driver-level credentials
	// Secret used by every RPC. Empty means the mounted directory or
	// environment.
	CredentialsSecretName      string
	CredentialsSecretNamespace string
	PolicyIfMatchVerified      bool
	// AllowUnconditionalPolicyWrites: see EnvAllowUnconditionalPolicyWrites.
	AllowUnconditionalPolicyWrites bool
	// AllowTokenPasswordOverlap: see EnvAllowTokenPasswordOverlap.
	AllowTokenPasswordOverlap bool
	// EnableGRPCReflection registers the gRPC reflection service. Off by
	// default; enable only while debugging.
	EnableGRPCReflection bool
	// RequireDedicatedGrantKey refuses grant records unless a dedicated
	// grant.key is configured. Off by default only to preserve upgrade
	// compatibility with 0.2.0 grant records wrapped by the REST credential.
	RequireDedicatedGrantKey bool

	// Enterprise opt-in features (all disabled by default).
	EnableGrantRotation   bool
	GrantRotationStateDir string
	GrantRotationInterval time.Duration
	GrantSecretFileDir    string
	EnableGuardrails      bool
	GuardrailProfile      string
	EnableAudit           bool
	AuditFile             string
	AuditSigningKeyFile   string
	EnableTracing         bool
	TraceExporter         string

	// Leader election (Kubernetes Lease). Disabled by default for
	// CLI/local runs; the Helm chart enables it. Zero durations mean
	// "use the default" (see Effective* helpers).
	LeaderElectionEnabled   bool
	LeaderElectionNamespace string
	LeaderElectionLeaseName string
	LeaderElectionIdentity  string
	LeaseDuration           time.Duration
	RenewDeadline           time.Duration
	RetryPeriod             time.Duration
}

// EffectiveLeaseDuration returns LeaseDuration, or the 15s default when unset.
func (d Driver) EffectiveLeaseDuration() time.Duration {
	if d.LeaseDuration != 0 {
		return d.LeaseDuration
	}
	return DefaultLeaderElectionLeaseDuration
}

// EffectiveRenewDeadline returns RenewDeadline, or the 10s default when unset.
func (d Driver) EffectiveRenewDeadline() time.Duration {
	if d.RenewDeadline != 0 {
		return d.RenewDeadline
	}
	return DefaultLeaderElectionRenewDeadline
}

// EffectiveRetryPeriod returns RetryPeriod, or the 2s default when unset.
func (d Driver) EffectiveRetryPeriod() time.Duration {
	if d.RetryPeriod != 0 {
		return d.RetryPeriod
	}
	return DefaultLeaderElectionRetryPeriod
}

// LeaderElectionEffectiveNamespace is the Lease namespace: the explicit
// leader-election namespace, else the driver namespace (POD_NAMESPACE).
func (d Driver) LeaderElectionEffectiveNamespace() string {
	return first(d.LeaderElectionNamespace, d.DriverNamespace)
}

// LeaderElectionEffectiveLeaseName is the Lease name, or the default.
func (d Driver) LeaderElectionEffectiveLeaseName() string {
	return first(d.LeaderElectionLeaseName, DefaultLeaderElectionLeaseName)
}

// LeaderElectionEffectiveIdentity is this replica's holder identity: the
// configured value, else POD_NAME, else the hostname.
func (d Driver) LeaderElectionEffectiveIdentity() string {
	return first(d.LeaderElectionIdentity, defaultLeaderElectionIdentity())
}

// defaultLeaderElectionIdentity derives a per-pod identity without any
// configuration: POD_NAME (downward API) wins, then HOSTNAME, then the OS
// hostname, then a static last resort so election never has an empty holder.
func defaultLeaderElectionIdentity() string {
	if v := strings.TrimSpace(os.Getenv("POD_NAME")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("HOSTNAME")); v != "" {
		return v
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return "cosi-driver-qumulo"
}

func FromEnv() Driver {
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		ns = "qumulo-cosi"
	}
	insecure := envBool(EnvInsecureTLS)
	floor := os.Getenv(EnvVersionFloor)
	if floor == "" {
		floor = qumulo.DefaultFloor
	}
	rest := os.Getenv(EnvRESTPort)
	if rest == "" {
		rest = naming.DefaultRESTPort
	}
	s3p := os.Getenv(EnvS3Port)
	if s3p == "" {
		s3p = naming.DefaultS3Port
	}
	region := os.Getenv(EnvRegion)
	if region == "" {
		region = naming.DefaultRegion
	}
	base := os.Getenv(EnvBasePath)
	if base == "" {
		base = "/k8s-buckets"
	}
	allow := os.Getenv("QUMULO_SECRET_NAMESPACES")
	var extra []string
	if allow != "" {
		for _, s := range strings.Split(allow, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				extra = append(extra, s)
			}
		}
	}
	return Driver{
		Name:             naming.DriverName,
		Address:          "unix:///var/lib/cosi/cosi.sock",
		MetricsAddress:   ":8081",
		DefaultEndpoint:  os.Getenv(EnvEndpoint),
		DefaultRESTPort:  rest,
		DefaultS3Port:    s3p,
		DefaultRegion:    region,
		DefaultBasePath:  base,
		VersionFloor:     floor,
		CredentialsDir:   DefaultCredentialsDir,
		InsecureSkipTLS:  insecure,
		CAFile:           os.Getenv(EnvCAFile),
		DriverNamespace:  ns,
		SecretNamespaces: extra,

		CredentialsSecretName:          strings.TrimSpace(os.Getenv(EnvCredentialsSecretName)),
		CredentialsSecretNamespace:     strings.TrimSpace(os.Getenv(EnvCredentialsSecretNamespace)),
		PolicyIfMatchVerified:          envBool(EnvPolicyIfMatchVerified),
		AllowUnconditionalPolicyWrites: envBool(EnvAllowUnconditionalPolicyWrites),
		AllowTokenPasswordOverlap:      envBool(EnvAllowTokenPasswordOverlap),
		EnableGRPCReflection:           envBool(EnvEnableGRPCReflection),
		RequireDedicatedGrantKey:       envBool(EnvRequireDedicatedGrantKey),

		EnableGrantRotation:   envBool(EnvEnableGrantRotation),
		GrantRotationStateDir: strings.TrimSpace(os.Getenv(EnvGrantRotationStateDir)),
		GrantRotationInterval: envDuration(EnvGrantRotationInterval, DefaultGrantRotationInterval),
		GrantSecretFileDir:    strings.TrimSpace(os.Getenv(EnvGrantSecretFileDir)),
		EnableGuardrails:      envBool(EnvEnableGuardrails),
		GuardrailProfile:      strings.TrimSpace(os.Getenv(EnvGuardrailProfile)),
		EnableAudit:           envBool(EnvEnableAudit),
		AuditFile:             strings.TrimSpace(os.Getenv(EnvAuditFile)),
		AuditSigningKeyFile:   strings.TrimSpace(os.Getenv(EnvAuditSigningKeyFile)),
		EnableTracing:         envBool(EnvEnableTracing),
		TraceExporter:         strings.ToLower(strings.TrimSpace(os.Getenv(EnvTraceExporter))),

		LeaderElectionEnabled:   envBool(EnvLeaderElection),
		LeaderElectionNamespace: first(strings.TrimSpace(os.Getenv(EnvLeaderElectionNamespace)), ns),
		LeaderElectionLeaseName: first(strings.TrimSpace(os.Getenv(EnvLeaderElectionLeaseName)), DefaultLeaderElectionLeaseName),
		LeaderElectionIdentity:  first(strings.TrimSpace(os.Getenv(EnvLeaderElectionIdentity)), defaultLeaderElectionIdentity()),
		LeaseDuration:           envDuration(EnvLeaderElectionLeaseDuration, DefaultLeaderElectionLeaseDuration),
		RenewDeadline:           envDuration(EnvLeaderElectionRenewDeadline, DefaultLeaderElectionRenewDeadline),
		RetryPeriod:             envDuration(EnvLeaderElectionRetryPeriod, DefaultLeaderElectionRetryPeriod),
	}
}

func envBool(key string) bool {
	v, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv(key)))
	return v
}

// envDuration parses a duration env var, falling back to def when unset or
// unparsable. LoadFromEnv reports the unparsable case as a startup error.
func envDuration(key string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return def
	}
	return v
}

// LoadFromEnv is FromEnv plus validation: a boolean switch that is set but
// not a valid boolean, or a malformed driver-level credentials Secret
// reference, is an error instead of silently falling back to the default.
// The returned Driver is fully populated even when err is non-nil.
func LoadFromEnv() (Driver, error) {
	d := FromEnv()
	var errs []error
	for _, key := range strictBoolEnvs {
		raw, set := os.LookupEnv(key)
		raw = strings.TrimSpace(raw)
		if !set || raw == "" {
			continue
		}
		if _, err := strconv.ParseBool(raw); err != nil {
			errs = append(errs, fmt.Errorf("%w: %s=%q is not a boolean (use true or false)", ErrInvalidDriverConfig, key, raw))
		}
	}
	for _, key := range strictDurationEnvs {
		raw, set := os.LookupEnv(key)
		raw = strings.TrimSpace(raw)
		if !set || raw == "" {
			continue
		}
		if _, err := time.ParseDuration(raw); err != nil {
			errs = append(errs, fmt.Errorf("%w: %s=%q is not a duration (use e.g. 15s)", ErrInvalidDriverConfig, key, raw))
		}
	}
	if err := d.Validate(); err != nil {
		errs = append(errs, err)
	}
	return d, errors.Join(errs...)
}

// Validate checks process-level settings that FromEnv or command-line flags
// populate. It is called again after flags are parsed.
func (d Driver) Validate() error {
	var errs []error
	name := strings.TrimSpace(d.CredentialsSecretName)
	if name != "" {
		if msgs := validation.IsDNS1123Subdomain(name); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("%w: %s %q is not a valid Secret name: %s", ErrInvalidDriverConfig, EnvCredentialsSecretName, name, strings.Join(msgs, "; ")))
		}
	}
	if ns := strings.TrimSpace(d.CredentialsSecretNamespace); ns != "" {
		if msgs := validation.IsDNS1123Label(ns); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("%w: %s %q is not a valid namespace: %s", ErrInvalidDriverConfig, EnvCredentialsSecretNamespace, ns, strings.Join(msgs, "; ")))
		}
	}
	if leaseName := strings.TrimSpace(d.LeaderElectionLeaseName); leaseName != "" {
		if msgs := validation.IsDNS1123Subdomain(leaseName); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("%w: %s %q is not a valid Lease name: %s", ErrInvalidDriverConfig, EnvLeaderElectionLeaseName, leaseName, strings.Join(msgs, "; ")))
		}
	}
	if leNS := strings.TrimSpace(d.LeaderElectionNamespace); leNS != "" {
		if msgs := validation.IsDNS1123Label(leNS); len(msgs) > 0 {
			errs = append(errs, fmt.Errorf("%w: %s %q is not a valid namespace: %s", ErrInvalidDriverConfig, EnvLeaderElectionNamespace, leNS, strings.Join(msgs, "; ")))
		}
	}
	if id := d.LeaderElectionIdentity; id != "" && strings.IndexFunc(id, unicode.IsControl) >= 0 {
		errs = append(errs, fmt.Errorf("%w: %s %q contains control characters", ErrInvalidDriverConfig, EnvLeaderElectionIdentity, id))
	}

	validatePath := func(env, value string, required bool) {
		value = strings.TrimSpace(value)
		if value == "" {
			if required {
				errs = append(errs, fmt.Errorf("%w: %s is required when its feature is enabled", ErrInvalidDriverConfig, env))
			}
			return
		}
		if strings.IndexFunc(value, unicode.IsControl) >= 0 {
			errs = append(errs, fmt.Errorf("%w: %s contains control characters", ErrInvalidDriverConfig, env))
		}
	}
	if strings.TrimSpace(d.GrantSecretFileDir) != "" {
		validatePath(EnvGrantSecretFileDir, d.GrantSecretFileDir, false)
	}
	if d.EnableGrantRotation {
		validatePath(EnvGrantRotationStateDir, d.GrantRotationStateDir, true)
	}
	if d.EnableGuardrails {
		name := d.EffectiveGuardrailProfile()
		if _, ok := policy.BuiltinProfile(name); !ok {
			errs = append(errs, fmt.Errorf("%w: %s=%q is not a built-in profile (supported: standard, restricted, hipaa, sec-17a-4, worm)", ErrInvalidDriverConfig, EnvGuardrailProfile, name))
		}
	}
	if d.EnableAudit {
		validatePath(EnvAuditFile, d.AuditFile, true)
		validatePath(EnvAuditSigningKeyFile, d.AuditSigningKeyFile, true)
	}
	if d.EnableTracing {
		switch d.EffectiveTraceExporter() {
		case "none", "memory", "otlp":
		default:
			errs = append(errs, fmt.Errorf("%w: %s=%q must be one of none, memory, otlp", ErrInvalidDriverConfig, EnvTraceExporter, d.TraceExporter))
		}
	}
	for _, tc := range []struct {
		env string
		dur time.Duration
	}{
		{EnvGrantRotationInterval, d.GrantRotationInterval},
		{EnvLeaderElectionLeaseDuration, d.LeaseDuration},
		{EnvLeaderElectionRenewDeadline, d.RenewDeadline},
		{EnvLeaderElectionRetryPeriod, d.RetryPeriod},
	} {
		if tc.dur < 0 {
			errs = append(errs, fmt.Errorf("%w: %s must not be negative (got %s)", ErrInvalidDriverConfig, tc.env, tc.dur))
		}
	}
	// Effective timings (zero means default) must satisfy client-go's
	// invariants: lease > renew > retry*1.2, otherwise two replicas could
	// both believe they hold the lease or the elector refuses to start.
	lease, renew, retry := d.EffectiveLeaseDuration(), d.EffectiveRenewDeadline(), d.EffectiveRetryPeriod()
	if lease > 0 && renew > 0 && lease <= renew {
		errs = append(errs, fmt.Errorf("%w: %s (%s) must be greater than %s (%s)", ErrInvalidDriverConfig, EnvLeaderElectionLeaseDuration, lease, EnvLeaderElectionRenewDeadline, renew))
	}
	if renew > 0 && retry > 0 && renew*5 <= retry*6 {
		errs = append(errs, fmt.Errorf("%w: %s (%s) must be greater than %s (%s) by the leader-election jitter factor", ErrInvalidDriverConfig, EnvLeaderElectionRenewDeadline, renew, EnvLeaderElectionRetryPeriod, retry))
	}
	return errors.Join(errs...)
}

// EffectiveGrantRotationInterval returns the configured primary-key lifetime,
// or the conservative 30-day default when a Config literal leaves it unset.
func (d Driver) EffectiveGrantRotationInterval() time.Duration {
	if d.GrantRotationInterval > 0 {
		return d.GrantRotationInterval
	}
	return DefaultGrantRotationInterval
}

// EffectiveGuardrailProfile returns the configured guardrail profile or the
// conservative built-in "standard" profile when guardrails are enabled
// without an explicit name.
func (d Driver) EffectiveGuardrailProfile() string {
	if name := strings.TrimSpace(d.GuardrailProfile); name != "" {
		return name
	}
	return "standard"
}

// EffectiveTraceExporter returns the configured trace exporter, defaulting to
// "none" when tracing is enabled without an exporter selection.
func (d Driver) EffectiveTraceExporter() string {
	if v := strings.ToLower(strings.TrimSpace(d.TraceExporter)); v != "" {
		return v
	}
	return "none"
}

// Warnings lists settings that are valid but probably not what the operator
// intended. The caller logs them at startup.
func (d Driver) Warnings() []string {
	var out []string
	if strings.TrimSpace(d.CredentialsSecretNamespace) != "" && strings.TrimSpace(d.CredentialsSecretName) == "" {
		out = append(out, fmt.Sprintf("%s is set but %s is not; the namespace is ignored and the mounted credentials directory or environment is used", EnvCredentialsSecretNamespace, EnvCredentialsSecretName))
	}
	return out
}

// Class is the resolved per-RPC class parameters.
type Class struct {
	Endpoint                   string
	RESTPort                   string
	S3Port                     string
	Region                     string
	CredentialsSecretName      string
	CredentialsSecretNamespace string
	BasePath                   string
	BucketPrefix               string
	DeleteRootDir              bool
	PurgeOnDelete              bool
	QuotaLimit                 int64
	Versioning                 string
	ObjectLockEnabled          bool
	ExistingBucketName         string
	InsecureSkipTLSVerify      bool
	AccessMode                 string
	ACLFallbackChmod           bool
	CABundlePEM                []byte
}

func ParseClass(params map[string]string, d Driver) (Class, error) {
	if params == nil {
		params = map[string]string{}
	}
	for key := range params {
		if _, ok := classParameterKeys[key]; !ok {
			return Class{}, fmt.Errorf("%w: unknown class parameter %q", ErrInvalidParameter, key)
		}
	}
	return parseClassValidated(params, d)
}

// ParseClassForCleanup parses the parameter map replayed on DeleteBucket and
// RevokeBucketAccess. Cleanup must stay reachable even when the stored
// context carries keys a newer (or older) driver no longer recognizes, so
// unknown keys are dropped instead of failing the RPC — a Bucket must never
// become undeletable because of a parameter its class once accepted.
func ParseClassForCleanup(params map[string]string, d Driver) (Class, error) {
	filtered := map[string]string{}
	for key, value := range params {
		if _, ok := classParameterKeys[key]; ok {
			filtered[key] = value
		}
	}
	return parseClassValidated(filtered, d)
}

func parseClassValidated(params map[string]string, d Driver) (Class, error) {
	c, err := parseClassValues(params, d)
	if err != nil && !errors.Is(err, ErrInvalidParameter) {
		err = fmt.Errorf("%w: %w", ErrInvalidParameter, err)
	}
	return c, err
}

func parseClassValues(params map[string]string, d Driver) (Class, error) {
	regionInput := d.DefaultRegion
	if raw, ok := params["region"]; ok {
		regionInput = raw
	}
	if regionInput == "" {
		regionInput = naming.DefaultRegion
	}
	if strings.IndexFunc(regionInput, unicode.IsControl) >= 0 {
		return Class{}, fmt.Errorf("region %q contains control characters", regionInput)
	}
	basePathInput := d.DefaultBasePath
	if raw, ok := params["basePath"]; ok {
		basePathInput = raw
	}
	if basePathInput == "" {
		basePathInput = "/k8s-buckets"
	}
	if strings.IndexFunc(basePathInput, unicode.IsControl) >= 0 {
		return Class{}, fmt.Errorf("basePath %q contains control characters", basePathInput)
	}
	c := Class{
		Endpoint:                   first(params["endpoint"], d.DefaultEndpoint),
		RESTPort:                   first(params["restPort"], d.DefaultRESTPort, naming.DefaultRESTPort),
		S3Port:                     first(params["s3Port"], d.DefaultS3Port, naming.DefaultS3Port),
		Region:                     strings.TrimSpace(regionInput),
		CredentialsSecretName:      params["credentialsSecretName"],
		CredentialsSecretNamespace: first(params["credentialsSecretNamespace"], d.DriverNamespace),
		BasePath:                   strings.TrimSpace(basePathInput),
		BucketPrefix:               params["bucketPrefix"],
		ExistingBucketName:         params["existingBucketName"],
		AccessMode:                 first(params["accessMode"], "rw"),
		Versioning:                 params["versioning"],
	}
	var err error
	if c.RESTPort, err = validatedPort("restPort", c.RESTPort); err != nil {
		return c, err
	}
	if c.S3Port, err = validatedPort("s3Port", c.S3Port); err != nil {
		return c, err
	}
	if c.BasePath, err = validatedBasePath(c.BasePath); err != nil {
		return c, err
	}
	if c.AccessMode, err = policy.NormalizeMode(c.AccessMode); err != nil {
		return c, err
	}
	// Booleans parse strictly: a malformed value is an error, never a silent
	// default. deleteRootDir defaults to true, so a typo like "flase" must
	// not quietly enable data deletion.
	if c.DeleteRootDir, err = parseBool(params, "deleteRootDir", true); err != nil {
		return c, err
	}
	if c.PurgeOnDelete, err = parseBool(params, "purgeOnDelete", false); err != nil {
		return c, err
	}
	if c.ObjectLockEnabled, err = parseBool(params, "objectLockEnabled", false); err != nil {
		return c, err
	}
	if c.InsecureSkipTLSVerify, err = parseBool(params, "insecureSkipTLSVerify", d.InsecureSkipTLS); err != nil {
		return c, err
	}
	if c.ACLFallbackChmod, err = parseBool(params, "aclFallbackChmod", false); err != nil {
		return c, err
	}
	if q := strings.TrimSpace(params["quotaLimit"]); q != "" {
		n, err := strconv.ParseInt(q, 10, 64)
		if err != nil {
			return c, fmt.Errorf("quotaLimit %q: %w", q, err)
		}
		if n <= 0 {
			return c, fmt.Errorf("quotaLimit %q must be greater than zero when set", q)
		}
		c.QuotaLimit = n
	}
	if c.ObjectLockEnabled && c.Versioning == "" {
		c.Versioning = "Enabled"
	}
	if c.Versioning != "" && c.Versioning != "Enabled" && c.Versioning != "Suspended" && c.Versioning != "Unversioned" {
		return c, fmt.Errorf("versioning %q: want Enabled, Suspended, or Unversioned", c.Versioning)
	}
	return c, nil
}

var classParameterKeys = map[string]struct{}{
	"endpoint": {}, "restPort": {}, "s3Port": {}, "region": {},
	"credentialsSecretName": {}, "credentialsSecretNamespace": {},
	"basePath": {}, "bucketPrefix": {}, "existingBucketName": {},
	"deleteRootDir": {}, "purgeOnDelete": {}, "quotaLimit": {},
	"versioning": {}, "objectLockEnabled": {}, "insecureSkipTLSVerify": {},
	"accessMode": {}, "aclFallbackChmod": {},
}

func validatedPort(name, value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return "", fmt.Errorf("%s %q must be a numeric TCP port from 1 through 65535", name, value)
		}
	}
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil || n == 0 {
		return "", fmt.Errorf("%s %q must be a numeric TCP port from 1 through 65535", name, value)
	}
	return strconv.FormatUint(n, 10), nil
}

func validatedBasePath(value string) (string, error) {
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("basePath %q contains control characters", value)
	}
	if !strings.HasPrefix(value, "/") {
		return "", fmt.Errorf("basePath %q must be an absolute POSIX path", value)
	}
	clean := path.Clean(value)
	if clean == "/" {
		return "", fmt.Errorf("basePath must not be the filesystem root")
	}
	if clean != value {
		return "", fmt.Errorf("basePath %q is not clean; use %q", value, clean)
	}
	return clean, nil
}

func parseBool(params map[string]string, key string, def bool) (bool, error) {
	v, ok := params[key]
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return def, fmt.Errorf("parameter %s=%q is not a valid boolean (use \"true\" or \"false\")", key, v)
	}
	return b, nil
}

func first(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// SecretReader fetches a Kubernetes Secret's data.
type SecretReader interface {
	GetSecret(ctx context.Context, namespace, name string) (map[string][]byte, error)
}

// DriverRegion is the process-level S3 region reported to every consumer.
func (d Driver) DriverRegion() string {
	return first(d.DefaultRegion, naming.DefaultRegion)
}

// DriverS3Port is the process-level S3 port reported to every consumer.
func (d Driver) DriverS3Port() (string, error) {
	port, err := validatedPort("s3Port", first(d.DefaultS3Port, naming.DefaultS3Port))
	if err != nil {
		return "", fmt.Errorf("%w: QUMULO_S3_PORT: %w", ErrInvalidParameter, err)
	}
	return port, nil
}

// DriverCredentialsSecretNamespace is the namespace of the driver-level
// credentials Secret.
func (d Driver) DriverCredentialsSecretNamespace() string {
	return first(d.CredentialsSecretNamespace, d.DriverNamespace)
}

// EnforceDriverBinding rejects class parameters that would make a create or
// grant use a different credential source, TLS trust policy, region, or S3
// port than the IDs-only cleanup RPCs. COSI v0.2.2 sends no parameters on
// RevokeBucketAccess, so any per-class override would silently diverge at
// teardown (for example a class-only insecureSkipTLSVerify that revoke cannot
// see). It returns the class bound to the driver-level settings.
func EnforceDriverBinding(params map[string]string, class Class, d Driver) (Class, error) {
	present := func(key string) (string, bool) {
		v, ok := params[key]
		if !ok || strings.TrimSpace(v) == "" {
			return "", false
		}
		return strings.TrimSpace(v), true
	}
	if _, ok := present("insecureSkipTLSVerify"); ok && class.InsecureSkipTLSVerify != d.InsecureSkipTLS {
		return class, fmt.Errorf("%w: insecureSkipTLSVerify=%t conflicts with the driver-level %s=%t; TLS policy must be identical for create, grant, revoke and delete", ErrInvalidParameter, class.InsecureSkipTLSVerify, EnvInsecureTLS, d.InsecureSkipTLS)
	}
	if name, ok := present("credentialsSecretName"); ok {
		if strings.TrimSpace(d.CredentialsSecretName) == "" {
			return class, fmt.Errorf("%w: credentialsSecretName %q requires the driver to be configured with the same Secret (%s) so revoke and delete use identical credentials", ErrInvalidParameter, name, EnvCredentialsSecretName)
		}
		if name != strings.TrimSpace(d.CredentialsSecretName) {
			return class, fmt.Errorf("%w: credentialsSecretName %q differs from the driver-level Secret %q", ErrInvalidParameter, name, d.CredentialsSecretName)
		}
	}
	if ns, ok := present("credentialsSecretNamespace"); ok && ns != d.DriverCredentialsSecretNamespace() {
		return class, fmt.Errorf("%w: credentialsSecretNamespace %q differs from the driver-level namespace %q", ErrInvalidParameter, ns, d.DriverCredentialsSecretNamespace())
	}
	if _, ok := present("region"); ok && class.Region != d.DriverRegion() {
		return class, fmt.Errorf("%w: region %q differs from the driver-level region %q (%s); BucketClass and BucketAccessClass must agree", ErrInvalidParameter, class.Region, d.DriverRegion(), EnvRegion)
	}
	if _, ok := present("s3Port"); ok {
		want, err := d.DriverS3Port()
		if err != nil {
			return class, err
		}
		if class.S3Port != want {
			return class, fmt.Errorf("%w: s3Port %q differs from the driver-level S3 port %q (%s); BucketClass and BucketAccessClass must agree", ErrInvalidParameter, class.S3Port, want, EnvS3Port)
		}
	}
	return BindToDriver(class, d)
}

// BindToDriver replaces every connection-identity setting on class with the
// driver-level value: credential source, TLS verification, region and S3
// port. Cleanup RPCs use it unconditionally so a stale or missing stored
// context can never select different credentials or trust.
func BindToDriver(class Class, d Driver) (Class, error) {
	class.CredentialsSecretName = strings.TrimSpace(d.CredentialsSecretName)
	class.CredentialsSecretNamespace = ""
	if class.CredentialsSecretName != "" {
		class.CredentialsSecretNamespace = d.DriverCredentialsSecretNamespace()
	}
	class.InsecureSkipTLSVerify = d.InsecureSkipTLS
	class.Region = d.DriverRegion()
	port, err := d.DriverS3Port()
	if err != nil {
		return class, err
	}
	class.S3Port = port
	return class, nil
}

// ResolveCredentials returns cluster credentials and the CA bundle for a
// class: the referenced Secret when set (EnforceDriverBinding/BindToDriver
// make that the driver-level Secret), otherwise the mounted directory, then
// the environment. The trust bundle is resolved the same way for every
// source; see resolveTrust.
func ResolveCredentials(ctx context.Context, class Class, d Driver, secrets SecretReader) (qumulo.Credentials, []byte, error) {
	if class.CredentialsSecretName != "" {
		if secrets == nil {
			return qumulo.Credentials{}, nil, fmt.Errorf("%w: credentialsSecretName set but no Kubernetes client configured", ErrCredentials)
		}
		ns := class.CredentialsSecretNamespace
		if ns == "" {
			ns = d.DriverNamespace
		}
		if !namespaceAllowed(ns, d) {
			return qumulo.Credentials{}, nil, fmt.Errorf("%w: refusing to read secret %s/%s: namespace not allowed (driver namespace %q, extras %v)", ErrCredentials, ns, class.CredentialsSecretName, d.DriverNamespace, d.SecretNamespaces)
		}
		data, err := secrets.GetSecret(ctx, ns, class.CredentialsSecretName)
		if err != nil {
			return qumulo.Credentials{}, nil, fmt.Errorf("%w: read credentials secret %s/%s: %w", ErrCredentials, ns, class.CredentialsSecretName, err)
		}
		c, ca, err := credsFromMapWithPolicy(data, d.AllowTokenPasswordOverlap)
		if err != nil {
			return c, nil, err
		}
		ca, err = resolveTrust(ca, d.CAFile)
		return c, ca, err
	}
	dir := d.CredentialsDir
	var mountedCA []byte
	if dir != "" {
		c, ca, material, err := credsFromDirWithPolicy(dir, d.AllowTokenPasswordOverlap)
		if err != nil {
			return c, nil, fmt.Errorf("%w: read credentials directory %q: %w", ErrCredentials, dir, err)
		}
		mountedCA = ca
		if material {
			ca, err = resolveTrust(ca, d.CAFile)
			return c, ca, err
		}
	}
	tok := os.Getenv("QUMULO_TOKEN")
	user := os.Getenv("QUMULO_USERNAME")
	pass := os.Getenv("QUMULO_PASSWORD")
	c := qumulo.Credentials{Token: tok, Username: user, Password: pass}
	hasUser := strings.TrimSpace(user) != ""
	hasPassword := strings.TrimSpace(pass) != ""
	if hasUser != hasPassword {
		return c, nil, fmt.Errorf("%w: QUMULO_USERNAME and QUMULO_PASSWORD must either both be set or both be unset", ErrCredentials)
	}
	if c.HasToken() && (hasUser || hasPassword) {
		return c, nil, fmt.Errorf("%w: environment credentials cannot combine QUMULO_TOKEN with QUMULO_USERNAME/QUMULO_PASSWORD", ErrCredentials)
	}
	ca, err := resolveTrust(mountedCA, d.CAFile)
	if err != nil {
		return c, nil, err
	}
	if !c.HasToken() && !c.HasPassword() {
		return c, ca, fmt.Errorf("%w: no Qumulo credentials: set the driver-level %s, mount %s, or export QUMULO_TOKEN", ErrCredentials, EnvCredentialsSecretName, dir)
	}
	return c, ca, nil
}

// PreflightCredentials resolves the driver-level credential source and
// trust bundle once, so a misconfigured Secret, overlapping authentication
// methods, or a conflicting CA is reported at startup instead of on the
// first teardown.
func PreflightCredentials(ctx context.Context, d Driver, secrets SecretReader) error {
	class, err := BindToDriver(Class{}, d)
	if err != nil {
		return err
	}
	_, _, err = ResolveCredentials(ctx, class, d, secrets)
	return err
}

// resolveTrust selects the one CA bundle used for every RPC. The bundle can
// come from the credential source (Secret ca.crt/ca.pem or mounted ca.crt)
// or from QUMULO_CA_FILE. An explicitly configured CA file must be readable
// and non-empty, and when both are present they must be identical: silently
// preferring one would let create/grant and revoke/delete verify the cluster
// against different roots.
func resolveTrust(credentialCA []byte, caFile string) ([]byte, error) {
	if strings.TrimSpace(caFile) == "" {
		return credentialCA, nil
	}
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read CA file %q: %w", ErrTrust, caFile, err)
	}
	if strings.TrimSpace(string(b)) == "" {
		return nil, fmt.Errorf("%w: read CA file %q: file is empty", ErrTrust, caFile)
	}
	if len(credentialCA) > 0 && strings.TrimSpace(string(credentialCA)) != strings.TrimSpace(string(b)) {
		return nil, fmt.Errorf("%w: CA bundle in the credential source differs from %s %q; configure exactly one trust bundle", ErrTrust, EnvCAFile, caFile)
	}
	return b, nil
}

func namespaceAllowed(ns string, d Driver) bool {
	if ns == "" || ns == d.DriverNamespace {
		return true
	}
	// The operator named this namespace explicitly for the driver-level
	// Secret (QUMULO_CREDENTIALS_SECRET_NAMESPACE). Class parameters can only
	// repeat it (EnforceDriverBinding), so allowing it widens nothing.
	if strings.TrimSpace(d.CredentialsSecretName) != "" && ns == strings.TrimSpace(d.CredentialsSecretNamespace) {
		return true
	}
	for _, extra := range d.SecretNamespaces {
		if extra == ns || extra == "*" {
			return true
		}
	}
	return false
}

// credentialLookup returns the trimmed value for key, whether it was
// present, and an error when it is present but unusable.
type credentialLookup func(key string) (value string, present bool, err error)

// parseCredentialMaterial applies one rule set to every credential source:
// the same key aliases, the same empty-value handling, the same conflict
// checks, and the same token+password overlap policy.
func parseCredentialMaterial(lookup credentialLookup, source string, allowOverlap bool) (qumulo.Credentials, []byte, bool, error) {
	pick := func(keys []string) (string, bool, error) {
		value, found := "", false
		for _, key := range keys {
			v, ok, err := lookup(key)
			if err != nil {
				return "", true, err
			}
			if !ok {
				continue
			}
			if found && v != value {
				return "", true, fmt.Errorf("%s has conflicting values for aliases %v", source, keys)
			}
			value, found = v, true
		}
		return value, found, nil
	}
	token, tokenPresent, err := pick(tokenKeys)
	if err != nil {
		return qumulo.Credentials{}, nil, true, err
	}
	username, usernamePresent, err := pick(usernameKeys)
	if err != nil {
		return qumulo.Credentials{}, nil, true, err
	}
	password, passwordPresent, err := pick(passwordKeys)
	if err != nil {
		return qumulo.Credentials{}, nil, true, err
	}
	ca, caPresent, err := pick(caKeys)
	if err != nil {
		return qumulo.Credentials{}, nil, true, err
	}
	material := tokenPresent || usernamePresent || passwordPresent
	if usernamePresent != passwordPresent {
		return qumulo.Credentials{}, nil, material, fmt.Errorf("%s username and password must either both be present or both be absent", source)
	}
	if tokenPresent && usernamePresent {
		if !allowOverlap {
			return qumulo.Credentials{}, nil, material, fmt.Errorf("%s combines a token with username/password; keep one authentication method per source (set %s=true only during a credential transition)", source, EnvAllowTokenPasswordOverlap)
		}
		slog.Warn("credential source contains both a token and username/password; using the token because the overlap transition switch is enabled", "source", source, "switch", EnvAllowTokenPasswordOverlap)
		username, password = "", ""
	}
	grantKey, _, err := lookup("grant.key")
	if err != nil {
		return qumulo.Credentials{}, nil, material, err
	}
	c := qumulo.Credentials{Token: token, Username: username, Password: password, GrantKey: grantKey}
	var caBytes []byte
	if caPresent {
		caBytes = []byte(ca)
	}
	if material && !c.HasToken() && !c.HasPassword() {
		return c, nil, material, fmt.Errorf("%s credentials are incomplete", source)
	}
	return c, caBytes, material, nil
}

func credsFromMap(data map[string][]byte) (qumulo.Credentials, []byte, error) {
	return credsFromMapWithPolicy(data, false)
}

func credsFromMapWithPolicy(data map[string][]byte, allowOverlap bool) (qumulo.Credentials, []byte, error) {
	lookup := func(key string) (string, bool, error) {
		raw, ok := data[key]
		if !ok {
			return "", false, nil
		}
		v := strings.TrimSpace(string(raw))
		if v == "" {
			return "", true, fmt.Errorf("secret key %q is present but empty", key)
		}
		return v, true, nil
	}
	c, ca, material, err := parseCredentialMaterial(lookup, "secret", allowOverlap)
	if err != nil {
		return c, nil, fmt.Errorf("%w: %w", ErrCredentials, err)
	}
	if !material {
		return c, ca, fmt.Errorf("%w: secret has neither token nor username/password", ErrCredentials)
	}
	return c, ca, nil
}

func credsFromDir(dir string) (qumulo.Credentials, []byte, error) {
	c, ca, _, err := credsFromDirWithPolicy(dir, false)
	return c, ca, err
}

func credsFromDirWithPolicy(dir string, allowOverlap bool) (qumulo.Credentials, []byte, bool, error) {
	lookup := func(name string) (string, bool, error) {
		full := filepath.Join(dir, name)
		b, err := os.ReadFile(full)
		if os.IsNotExist(err) {
			return "", false, nil
		}
		if err != nil {
			return "", true, fmt.Errorf("read %q: %w", full, err)
		}
		value := strings.TrimSpace(string(b))
		if value == "" {
			return "", true, fmt.Errorf("credential file %q is present but empty", full)
		}
		return value, true, nil
	}
	return parseCredentialMaterial(lookup, "mounted credentials", allowOverlap)
}

func (c Class) DialConfig(creds qumulo.Credentials, ca []byte, log any) qumulo.DialConfig {
	return qumulo.DialConfig{
		Endpoint:    c.Endpoint,
		RESTPort:    c.RESTPort,
		Credentials: creds,
		TLS: qumulo.TLSConfig{
			InsecureSkipVerify: c.InsecureSkipTLSVerify,
			CABundlePEM:        ca,
		},
	}
}
