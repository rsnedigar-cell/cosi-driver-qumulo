// Package doctor implements non-mutating preflight checks, least-privilege
// auditing, TLS posture checks, If-Match qualification, and support-bundle
// generation for the Qumulo COSI/CSI drivers.
package doctor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Status is the outcome of one doctor check or a whole report.
type Status string

const (
	StatusPass Status = "pass"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
)

// Convenience aliases.
const (
	Pass = StatusPass
	Warn = StatusWarn
	Fail = StatusFail
)

func (s Status) rank() int {
	switch Status(strings.ToLower(string(s))) {
	case StatusFail:
		return 3
	case StatusWarn:
		return 2
	default:
		return 1
	}
}

func worseStatus(a, b Status) Status {
	if a.rank() >= b.rank() {
		return a
	}
	return b
}

// RoleProfile selects the required least-privilege set.
type RoleProfile string

const (
	ProfileCOSI RoleProfile = "cosi"
	ProfileCSI  RoleProfile = "csi"
	ProfileDual RoleProfile = "dual"
	ProfileFull RoleProfile = "full"
	ProfileBoth RoleProfile = "both"

	// Descriptive aliases.
	ProfileCOSIOnly     = ProfileCOSI
	ProfileCSIOnly      = ProfileCSI
	ProfileDualProtocol = ProfileDual
)

// NormalizeProfile maps accepted profile spellings to cosi, csi or dual.
func NormalizeProfile(p RoleProfile) (RoleProfile, error) {
	switch strings.ToLower(strings.TrimSpace(string(p))) {
	case "", "cosi", "cosi-only", "cosionly":
		return ProfileCOSI, nil
	case "csi", "csi-only", "csionly":
		return ProfileCSI, nil
	case "dual", "dual-protocol", "dualprotocol", "full", "both", "cosi+csi", "csi+cosi":
		return ProfileDual, nil
	default:
		return "", fmt.Errorf("unknown role profile %q (want cosi, csi, or dual)", p)
	}
}

// RequiredPrivileges returns the exact least-privilege privilege set for a
// profile. It mirrors hack/create-driver-role.sh.
func RequiredPrivileges(profile RoleProfile) ([]string, error) {
	normalized, err := NormalizeProfile(profile)
	if err != nil {
		return nil, err
	}
	cosi := []string{
		"PRIVILEGE_S3_BUCKETS_READ",
		"PRIVILEGE_S3_BUCKETS_WRITE",
		"PRIVILEGE_S3_SETTINGS_READ",
		"PRIVILEGE_S3_CREDENTIALS_READ",
		"PRIVILEGE_S3_CREDENTIALS_WRITE",
		"PRIVILEGE_LOCAL_GROUP_READ",
		"PRIVILEGE_LOCAL_USER_READ",
		"PRIVILEGE_LOCAL_USER_WRITE",
		"PRIVILEGE_FS_ATTRIBUTES_READ",
		"PRIVILEGE_S3_UPLOADS_READ",
		"PRIVILEGE_S3_UPLOADS_WRITE",
		"PRIVILEGE_QUOTA_READ",
		"PRIVILEGE_QUOTA_WRITE",
	}
	csi := []string{
		"PRIVILEGE_LOCAL_GROUP_READ",
		"PRIVILEGE_LOCAL_USER_READ",
		"PRIVILEGE_FS_ATTRIBUTES_READ",
		"PRIVILEGE_FS_DELETE_TREE_READ",
		"PRIVILEGE_FS_DELETE_TREE_WRITE",
		"PRIVILEGE_QUOTA_READ",
		"PRIVILEGE_QUOTA_WRITE",
		"PRIVILEGE_NFS_EXPORT_READ",
		"PRIVILEGE_NFS_EXPORT_WRITE",
		"PRIVILEGE_SMB_SHARE_READ",
		"PRIVILEGE_SMB_SHARE_WRITE",
	}
	switch normalized {
	case ProfileCOSI:
		return cosi, nil
	case ProfileCSI:
		return csi, nil
	default:
		seen := make(map[string]struct{}, len(cosi)+len(csi))
		out := make([]string, 0, len(cosi)+len(csi))
		for _, p := range append(append([]string{}, cosi...), csi...) {
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
		sort.Strings(out)
		return out, nil
	}
}

var extraDangerousPrivileges = map[string]struct{}{
	"PRIVILEGE_CLUSTER_ADMIN":       {},
	"*":                             {},
	"PRIVILEGE_ROOT":                {},
	"PRIVILEGE_AUDIT_WRITE":         {},
	"PRIVILEGE_FILE_FULL_ACCESS":    {},
	"PRIVILEGE_ACCESS_TOKENS_WRITE": {},
}

func dangerousPrivilege(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return false
	}
	upper := strings.ToUpper(trimmed)
	if _, ok := extraDangerousPrivileges[upper]; ok {
		return true
	}
	if _, ok := extraDangerousPrivileges[trimmed]; ok {
		return true
	}
	if trimmed == "*" || strings.Contains(trimmed, "*") {
		return true
	}
	if strings.HasPrefix(upper, "PRIVILEGE_CLUSTER_ADMIN") {
		return true
	}
	return false
}

// PrivilegeAudit is the result of comparing assigned privileges with the
// required minimum set for a profile.
type PrivilegeAudit struct {
	Profile     RoleProfile `json:"profile"`
	Status      Status      `json:"status"`
	Required    []string    `json:"required"`
	Granted     []string    `json:"granted"`
	Missing     []string    `json:"missing,omitempty"`
	Dangerous   []string    `json:"dangerous,omitempty"`
	OverlyBroad []string    `json:"overly_broad,omitempty"`
	Message     string      `json:"message"`
}

// AuditPrivileges audits granted privileges for profile. Missing required
// privileges always FAIL. Any grant outside the selected profile's allowed
// set (plus extraAllowed, for example explicitly enabled snapshot grants) is
// reported as overly broad and WARNs, or FAILs when strict is true.
func AuditPrivileges(granted []string, profile RoleProfile, strict bool, extraAllowed ...string) PrivilegeAudit {
	normalizedProfile, err := NormalizeProfile(profile)
	if err != nil {
		normalizedProfile = ProfileCOSI
	}
	required, _ := RequiredPrivileges(normalizedProfile)
	allowed := make(map[string]struct{}, len(required)+len(extraAllowed))
	for _, p := range required {
		allowed[p] = struct{}{}
	}
	for _, p := range extraAllowed {
		if p = strings.TrimSpace(p); p != "" {
			allowed[p] = struct{}{}
		}
	}
	present := make(map[string]struct{}, len(granted))
	grantedCopy := make([]string, 0, len(granted))
	wildcard := false
	for _, p := range granted {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, dup := present[p]; dup {
			continue
		}
		present[p] = struct{}{}
		grantedCopy = append(grantedCopy, p)
		if p == "*" {
			wildcard = true
		}
	}
	sort.Strings(grantedCopy)
	missing := make([]string, 0)
	if !wildcard {
		for _, p := range required {
			if _, ok := present[p]; !ok {
				missing = append(missing, p)
			}
		}
	}
	dangerous := make([]string, 0)
	overlyBroad := make([]string, 0)
	for _, p := range grantedCopy {
		if dangerousPrivilege(p) {
			dangerous = append(dangerous, p)
		}
		if _, ok := allowed[p]; !ok {
			overlyBroad = append(overlyBroad, p)
		}
	}
	sort.Strings(required)
	sort.Strings(missing)
	sort.Strings(dangerous)
	sort.Strings(overlyBroad)
	audit := PrivilegeAudit{
		Profile:     normalizedProfile,
		Required:    append([]string(nil), required...),
		Granted:     grantedCopy,
		Missing:     missing,
		Dangerous:   dangerous,
		OverlyBroad: overlyBroad,
	}
	switch {
	case len(missing) > 0:
		audit.Status = StatusFail
		audit.Message = fmt.Sprintf("missing %d required privilege(s): %s", len(missing), strings.Join(missing, ", "))
		if len(overlyBroad) > 0 {
			audit.Message += fmt.Sprintf("; overly broad privileges present: %s", strings.Join(overlyBroad, ", "))
		}
	case len(overlyBroad) > 0 && strict:
		audit.Status = StatusFail
		audit.Message = fmt.Sprintf("strict mode rejects overly broad privilege(s): %s", strings.Join(overlyBroad, ", "))
	case len(overlyBroad) > 0:
		audit.Status = StatusWarn
		audit.Message = fmt.Sprintf("overly broad privilege(s) present: %s", strings.Join(overlyBroad, ", "))
	default:
		audit.Status = StatusPass
		audit.Message = fmt.Sprintf("all %d required %s privileges are present", len(required), normalizedProfile)
	}
	return audit
}

// IfMatchStatus is the classification of Core If-Match/ETag behavior.
type IfMatchStatus string

const (
	IfMatchSupported    IfMatchStatus = "supported"
	IfMatchUnsupported  IfMatchStatus = "unsupported"
	IfMatchInconclusive IfMatchStatus = "inconclusive"
)

// IfMatchResult is returned by ClusterProbe.CheckIfMatch.
type IfMatchResult struct {
	Status         IfMatchStatus `json:"status"`
	ProbePath      string        `json:"probe_path,omitempty"`
	ETagPresent    bool          `json:"etag_present,omitempty"`
	Conditional    bool          `json:"conditional_tested,omitempty"`
	WriteQualified bool          `json:"write_qualified,omitempty"`
	Evidence       string        `json:"evidence,omitempty"`
	Reason         string        `json:"reason,omitempty"`
}

// TLSInfo describes the observed TLS security posture of the cluster endpoint.
type TLSInfo struct {
	Endpoint           string    `json:"endpoint,omitempty"`
	Scheme             string    `json:"scheme,omitempty"`
	TLSVersion         uint16    `json:"tls_version,omitempty"`
	Version            string    `json:"version,omitempty"`
	TLSVersionName     string    `json:"tls_version_name,omitempty"`
	CipherSuite        string    `json:"cipher_suite,omitempty"`
	Verified           bool      `json:"verified"`
	VerifiedChains     int       `json:"verified_chains,omitempty"`
	InsecureSkipVerify bool      `json:"insecure_skip_verify"`
	ServerName         string    `json:"server_name,omitempty"`
	NotAfter           time.Time `json:"not_after,omitempty"`
	Expired            bool      `json:"expired,omitempty"`
	Error              string    `json:"error,omitempty"`
}

// ClusterProbe is the pluggable, read-only cluster probe used by all checks.
// Implementations must never mutate cluster data; all methods should use
// read-only requests (GET/HEAD, plus authentication session login if needed).
type ClusterProbe interface {
	Version(ctx context.Context) (string, error)
	CheckIfMatch(ctx context.Context, bucket string) (IfMatchResult, error)
	AssignedPrivileges(ctx context.Context) ([]string, error)
	TLSInfo(ctx context.Context) (TLSInfo, error)
}

// Optional probe capabilities used by support bundles.
type LogProvider interface {
	Logs(ctx context.Context) ([]string, error)
}

type DiagnosticProvider interface {
	Diagnostics(ctx context.Context) (map[string]string, error)
}

type ConfigSummaryProvider interface {
	ConfigSummary() map[string]string
}

// adaptedProbe lets probe implementations using common method-name aliases
// participate without changing the documented ClusterProbe interface.
type adaptedProbe struct{ raw any }

func adaptProbe(value any) (ClusterProbe, bool) {
	if value == nil {
		return nil, false
	}
	if p, ok := value.(ClusterProbe); ok {
		return p, true
	}
	hasVersion := false
	switch value.(type) {
	case interface {
		Version(context.Context) (string, error)
	}, interface {
		GetVersion(context.Context) (string, error)
	}, interface {
		ClusterVersion(context.Context) (string, error)
	}, interface {
		CoreVersion(context.Context) (string, error)
	}:
		hasVersion = true
	}
	if !hasVersion {
		return nil, false
	}
	return &adaptedProbe{raw: value}, true
}

func (a *adaptedProbe) Version(ctx context.Context) (string, error) {
	switch p := a.raw.(type) {
	case interface {
		Version(context.Context) (string, error)
	}:
		return p.Version(ctx)
	case interface {
		GetVersion(context.Context) (string, error)
	}:
		return p.GetVersion(ctx)
	case interface {
		ClusterVersion(context.Context) (string, error)
	}:
		return p.ClusterVersion(ctx)
	case interface {
		CoreVersion(context.Context) (string, error)
	}:
		return p.CoreVersion(ctx)
	default:
		return "", fmt.Errorf("doctor: probe %T has no version method", a.raw)
	}
}

func normalizeIfMatchStatus(value any) IfMatchStatus {
	s := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", value)))
	switch s {
	case "supported", "true", "ok", "pass":
		return IfMatchSupported
	case "unsupported", "false", "none", "no":
		return IfMatchUnsupported
	default:
		return IfMatchInconclusive
	}
}

func (a *adaptedProbe) CheckIfMatch(ctx context.Context, bucket string) (IfMatchResult, error) {
	switch p := a.raw.(type) {
	case interface {
		CheckIfMatch(context.Context, string) (IfMatchResult, error)
	}:
		return p.CheckIfMatch(ctx, bucket)
	case interface {
		ProbeIfMatch(context.Context, string) (IfMatchResult, error)
	}:
		return p.ProbeIfMatch(ctx, bucket)
	case interface {
		CheckIfMatch(context.Context) (IfMatchResult, error)
	}:
		return p.CheckIfMatch(ctx)
	case interface {
		ProbeIfMatch(context.Context) (IfMatchResult, error)
	}:
		return p.ProbeIfMatch(ctx)
	case interface {
		CheckIfMatch(context.Context, string) (IfMatchStatus, error)
	}:
		status, err := p.CheckIfMatch(ctx, bucket)
		return IfMatchResult{Status: status}, err
	case interface {
		CheckIfMatch(context.Context, string) (string, error)
	}:
		status, err := p.CheckIfMatch(ctx, bucket)
		return IfMatchResult{Status: normalizeIfMatchStatus(status)}, err
	case interface {
		CheckIfMatch(context.Context, string) (bool, error)
	}:
		ok, err := p.CheckIfMatch(ctx, bucket)
		if err != nil {
			return IfMatchResult{Status: IfMatchInconclusive}, err
		}
		if ok {
			return IfMatchResult{Status: IfMatchSupported}, nil
		}
		return IfMatchResult{Status: IfMatchUnsupported}, nil
	default:
		return IfMatchResult{Status: IfMatchInconclusive, Reason: fmt.Sprintf("probe %T has no If-Match method", a.raw)}, fmt.Errorf("doctor: probe %T has no If-Match method", a.raw)
	}
}

func (a *adaptedProbe) AssignedPrivileges(ctx context.Context) ([]string, error) {
	switch p := a.raw.(type) {
	case interface {
		AssignedPrivileges(context.Context) ([]string, error)
	}:
		return p.AssignedPrivileges(ctx)
	case interface {
		GetPrivileges(context.Context) ([]string, error)
	}:
		return p.GetPrivileges(ctx)
	case interface {
		Privileges(context.Context) ([]string, error)
	}:
		return p.Privileges(ctx)
	case interface {
		GetAssignedPrivileges(context.Context) ([]string, error)
	}:
		return p.GetAssignedPrivileges(ctx)
	case interface {
		Roles(context.Context) ([]string, error)
	}:
		return p.Roles(ctx)
	default:
		return nil, fmt.Errorf("doctor: probe %T has no privileges method", a.raw)
	}
}

func (a *adaptedProbe) TLSInfo(ctx context.Context) (TLSInfo, error) {
	switch p := a.raw.(type) {
	case interface {
		TLSInfo(context.Context) (TLSInfo, error)
	}:
		return p.TLSInfo(ctx)
	case interface {
		GetTLSInfo(context.Context) (TLSInfo, error)
	}:
		return p.GetTLSInfo(ctx)
	case interface {
		TLS(context.Context) (TLSInfo, error)
	}:
		return p.TLS(ctx)
	case interface {
		ProbeTLS(context.Context) (TLSInfo, error)
	}:
		return p.ProbeTLS(ctx)
	default:
		return TLSInfo{}, fmt.Errorf("doctor: probe %T has no TLS method", a.raw)
	}
}

func (a *adaptedProbe) Logs(ctx context.Context) ([]string, error) {
	switch p := a.raw.(type) {
	case interface {
		Logs(context.Context) ([]string, error)
	}:
		return p.Logs(ctx)
	case interface {
		GetLogs(context.Context) ([]string, error)
	}:
		return p.GetLogs(ctx)
	case interface {
		DiagnosticLogs(context.Context) ([]string, error)
	}:
		return p.DiagnosticLogs(ctx)
	default:
		return nil, nil
	}
}

func (a *adaptedProbe) Diagnostics(ctx context.Context) (map[string]string, error) {
	switch p := a.raw.(type) {
	case interface {
		Diagnostics(context.Context) (map[string]string, error)
	}:
		return p.Diagnostics(ctx)
	case interface {
		GetDiagnostics(context.Context) (map[string]string, error)
	}:
		return p.GetDiagnostics(ctx)
	default:
		return nil, nil
	}
}

func (a *adaptedProbe) ConfigSummary() map[string]string {
	switch p := a.raw.(type) {
	case interface{ ConfigSummary() map[string]string }:
		return p.ConfigSummary()
	case interface{ GetConfigSummary() map[string]string }:
		return p.GetConfigSummary()
	default:
		return nil
	}
}

func (a *adaptedProbe) RedactionSecrets() []string {
	if p, ok := a.raw.(interface{ RedactionSecrets() []string }); ok {
		return p.RedactionSecrets()
	}
	return nil
}

// FeatureSupport reports whether one Core feature is supported by the
// observed Core version.
type FeatureSupport struct {
	Name           string `json:"name"`
	Supported      bool   `json:"supported"`
	MinimumVersion string `json:"minimum_version,omitempty"`
	Detail         string `json:"detail,omitempty"`
}

// VersionReport captures Core version/feature qualification.
type VersionReport struct {
	Version        string                    `json:"version"`
	MinimumVersion string                    `json:"minimum_version"`
	Qualified      bool                      `json:"qualified"`
	Features       map[string]FeatureSupport `json:"features,omitempty"`
	FeatureList    []FeatureSupport          `json:"feature_list,omitempty"`
}

// Feature names reported by the doctor.
const (
	FeatureS3        = "s3"
	FeatureSnapshots = "snapshots"
	FeatureQuotas    = "quotas"
	FeatureNFSv41    = "nfsv4.1"
	FeatureSMB3      = "smb3"
)

var doctorFeatureOrder = []string{
	FeatureS3,
	FeatureSnapshots,
	FeatureQuotas,
	FeatureNFSv41,
	FeatureSMB3,
}

var doctorFeatureMinima = map[string]string{
	FeatureS3:        qumulo.AbsoluteMinimum,
	FeatureSnapshots: qumulo.FeatureMinima[qumulo.FeatureSnapshots],
	FeatureQuotas:    qumulo.FeatureMinima[qumulo.FeatureQuota],
	FeatureNFSv41:    qumulo.AbsoluteMinimum,
	FeatureSMB3:      qumulo.AbsoluteMinimum,
}

func featureSupport(version, feature string) FeatureSupport {
	min := doctorFeatureMinima[feature]
	supported, _, err := qumulo.Supports(version, feature)
	if err != nil {
		// Features not in qumulo.FeatureMinima use the explicit doctor table.
		cv, cvErr := qumulo.ParseCoreVersion(version)
		if cvErr != nil {
			return FeatureSupport{Name: feature, MinimumVersion: min, Detail: cvErr.Error()}
		}
		mv, mvErr := qumulo.ParseCoreVersion(min)
		if mvErr != nil {
			return FeatureSupport{Name: feature, MinimumVersion: min, Detail: mvErr.Error()}
		}
		return FeatureSupport{
			Name:           feature,
			Supported:      !cv.LessThan(mv),
			MinimumVersion: min,
			Detail:         fmt.Sprintf("Core %s, requires %s+", cv.String(), min),
		}
	}
	return FeatureSupport{
		Name:           feature,
		Supported:      supported,
		MinimumVersion: min,
		Detail:         fmt.Sprintf("Core %s, requires %s+", version, min),
	}
}

// Check is one named doctor result.
type Check struct {
	ID      string         `json:"id"`
	Name    string         `json:"name"`
	Status  Status         `json:"status"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// TLSCheck is the detailed TLS posture check result.
type TLSCheck struct {
	Status  Status  `json:"status"`
	Message string  `json:"message"`
	Info    TLSInfo `json:"info"`
	Minimum string  `json:"minimum,omitempty"`
}

// Report is the complete non-mutating doctor/preflight report.
type Report struct {
	Status     Status                    `json:"status"`
	Checks     []Check                   `json:"checks"`
	Version    *VersionReport            `json:"version,omitempty"`
	Features   map[string]FeatureSupport `json:"features,omitempty"`
	IfMatch    *IfMatchResult            `json:"if_match,omitempty"`
	Privileges *PrivilegeAudit           `json:"privileges,omitempty"`
	TLS        *TLSCheck                 `json:"tls,omitempty"`
	Strict     bool                      `json:"strict"`
}

// HasFail reports whether any check failed.
func (r *Report) HasFail() bool {
	if r == nil {
		return true
	}
	return r.Status == StatusFail
}

// HasWarn reports whether any check warned.
func (r *Report) HasWarn() bool {
	if r == nil {
		return false
	}
	if r.Status == StatusWarn {
		return true
	}
	for _, c := range r.Checks {
		if c.Status == StatusWarn {
			return true
		}
	}
	return false
}

// Options configures doctor checks.
type Options struct {
	Profile          RoleProfile
	MinimumVersion   string
	MinVersion       string
	Strict           bool
	RequireSnapshots bool
	Snapshots        bool
	ProbeBucket      string
	RedactIPs        bool
	Endpoint         string
}

func (o Options) minimumVersion() string {
	if strings.TrimSpace(o.MinimumVersion) != "" {
		return strings.TrimSpace(o.MinimumVersion)
	}
	if strings.TrimSpace(o.MinVersion) != "" {
		return strings.TrimSpace(o.MinVersion)
	}
	return qumulo.DefaultFloor
}

func (o Options) profile() RoleProfile {
	p, err := NormalizeProfile(o.Profile)
	if err != nil {
		return ProfileCOSI
	}
	return p
}

func (o Options) requireSnapshots() bool { return o.RequireSnapshots || o.Snapshots }

// Doctor executes checks against a ClusterProbe.
type Doctor struct {
	Probe   any
	Options Options
	probe   ClusterProbe
}

// New builds a Doctor.
func New(probe any, opts ...Options) *Doctor {
	d := &Doctor{Probe: probe}
	if len(opts) > 0 {
		d.Options = opts[0]
	}
	return d
}

// Run executes all non-mutating checks and returns a report. A nil probe
// returns an error; operational probe failures are represented in the report
// so the CLI can still emit JSON diagnostics.
func (d *Doctor) Run(ctx context.Context) (*Report, error) {
	if d == nil || d.Probe == nil {
		return nil, fmt.Errorf("doctor: nil cluster probe")
	}
	probe, ok := adaptProbe(d.Probe)
	if !ok || probe == nil {
		return nil, fmt.Errorf("doctor: value %T does not implement ClusterProbe", d.Probe)
	}
	// Keep the adapted probe run-local so concurrent Run calls on one Doctor
	// never race on shared probe state.
	run := *d
	run.probe = probe
	if ctx == nil {
		ctx = context.Background()
	}
	report := &Report{Status: StatusPass, Strict: run.Options.Strict}

	// 1. Core version and feature qualification.
	versionCheck, versionReport := run.checkVersion(ctx)
	report.Version = versionReport
	if versionReport != nil {
		report.Features = versionReport.Features
	}
	report.Checks = append(report.Checks, versionCheck)

	// 2. If-Match qualification.
	ifMatchCheck, ifMatch := run.checkIfMatch(ctx)
	report.IfMatch = ifMatch
	report.Checks = append(report.Checks, ifMatchCheck)

	// 3. Least-privilege role audit.
	privCheck, privAudit := run.checkPrivileges(ctx)
	report.Privileges = privAudit
	report.Checks = append(report.Checks, privCheck)

	// 4. TLS and security posture.
	tlsCheck, tlsResult := run.checkTLS(ctx)
	report.TLS = tlsResult
	report.Checks = append(report.Checks, tlsCheck)

	report.Status = StatusPass
	for _, c := range report.Checks {
		report.Status = worseStatus(report.Status, c.Status)
	}
	// Probe errors can echo credentials or signed URLs. Sanitize every report,
	// not only support bundles, before it reaches text or JSON output.
	sanitizeReport(report, false)
	return report, nil
}

func (d *Doctor) activeProbe() ClusterProbe {
	if d.probe != nil {
		return d.probe
	}
	if p, ok := adaptProbe(d.Probe); ok {
		return p
	}
	return nil
}

func (d *Doctor) checkVersion(ctx context.Context) (Check, *VersionReport) {
	check := Check{ID: "core-version", Name: "Core Version & Feature Qualification"}
	rev, err := d.activeProbe().Version(ctx)
	report := &VersionReport{MinimumVersion: d.Options.minimumVersion(), Features: map[string]FeatureSupport{}}
	if err != nil {
		check.Status = StatusFail
		check.Message = fmt.Sprintf("failed to query Core version: %v", err)
		report.Features = featureReportsFromVersion("")
		for _, name := range doctorFeatureOrder {
			report.FeatureList = append(report.FeatureList, report.Features[name])
		}
		check.Details = map[string]any{"error": err.Error()}
		return check, report
	}
	report.Version = rev
	features := featureReportsFromVersion(rev)
	report.Features = features
	for _, name := range doctorFeatureOrder {
		report.FeatureList = append(report.FeatureList, features[name])
	}
	floorErr := qumulo.CheckFloor(rev, report.MinimumVersion)
	qualified := floorErr == nil
	// If snapshots are explicitly required, an unsupported snapshots feature
	// must fail qualification as well.
	if qualified && d.Options.requireSnapshots() && !features[FeatureSnapshots].Supported {
		qualified = false
	}
	report.Qualified = qualified
	check.Details = map[string]any{
		"version":         rev,
		"minimum_version": report.MinimumVersion,
		"qualified":       qualified,
		"features":        features,
	}
	if !qualified {
		check.Status = StatusFail
		if floorErr != nil {
			check.Message = floorErr.Error()
		} else {
			check.Message = "Core version does not satisfy the requested feature set"
		}
	} else {
		check.Status = StatusPass
		displayVersion := strings.TrimSpace(rev)
		if !strings.HasPrefix(strings.ToLower(displayVersion), "qumulo core") {
			displayVersion = "Qumulo Core " + displayVersion
		}
		check.Message = fmt.Sprintf("%s satisfies floor %s", displayVersion, report.MinimumVersion)
		if d.Options.requireSnapshots() {
			check.Message += " with snapshot support"
		}
	}
	return check, report
}

func featureReportsFromVersion(rev string) map[string]FeatureSupport {
	out := make(map[string]FeatureSupport, len(doctorFeatureOrder))
	for _, feature := range doctorFeatureOrder {
		if rev == "" {
			out[feature] = FeatureSupport{Name: feature, MinimumVersion: doctorFeatureMinima[feature], Detail: "Core version unavailable"}
			continue
		}
		out[feature] = featureSupport(rev, feature)
	}
	return out
}

func (d *Doctor) checkIfMatch(ctx context.Context) (Check, *IfMatchResult) {
	check := Check{ID: "if-match", Name: "If-Match Qualification"}
	bucket := d.Options.ProbeBucket
	if bucket == "" {
		bucket = "qumulo-doctor-probe"
	}
	result, err := d.activeProbe().CheckIfMatch(ctx, bucket)
	if err != nil {
		result.Status = IfMatchInconclusive
		if result.Reason == "" {
			result.Reason = err.Error()
		}
	}
	result.Status = IfMatchStatus(strings.ToLower(strings.TrimSpace(string(result.Status))))
	// A read-only probe cannot establish that bucket-policy PUT rejects stale
	// validators. Only evidence from the documented disposable-bucket test on
	// the target Core build may qualify write enforcement.
	if result.Status == IfMatchSupported && !result.WriteQualified {
		result.Status = IfMatchInconclusive
		if result.Reason == "" {
			result.Reason = "write-qualified evidence from the documented disposable-bucket PUT test is required"
		} else {
			result.Reason += "; write-qualified evidence from the documented disposable-bucket PUT test is required"
		}
	}
	switch result.Status {
	case IfMatchUnsupported:
		check.Status = StatusFail
		check.Message = "Core If-Match behavior is unsupported; conditional policy writes are not safe"
		if result.Reason != "" {
			check.Message += ": " + result.Reason
		}
	case IfMatchSupported:
		check.Status = StatusPass
		check.Message = "Core If-Match/ETag behavior is write-qualified"
		if result.Evidence != "" {
			check.Message += ": " + result.Evidence
		}
		if result.ProbePath != "" {
			check.Message += " (" + result.ProbePath + ")"
		}
	default:
		result.Status = IfMatchInconclusive
		check.Status = StatusWarn
		check.Message = "Core If-Match behavior is inconclusive; qualify on a disposable bucket before enabling policy writes"
		if result.Reason != "" {
			check.Message += ": " + result.Reason
		}
	}
	check.Details = map[string]any{
		"status":          string(result.Status),
		"probe_path":      result.ProbePath,
		"etag_present":    result.ETagPresent,
		"conditional":     result.Conditional,
		"write_qualified": result.WriteQualified,
		"evidence":        result.Evidence,
		"reason":          result.Reason,
	}
	return check, &result
}

func (d *Doctor) checkPrivileges(ctx context.Context) (Check, *PrivilegeAudit) {
	check := Check{ID: "privileges", Name: "Least-Privilege Role Audit"}
	profile := d.Options.profile()
	granted, err := d.activeProbe().AssignedPrivileges(ctx)
	var audit PrivilegeAudit
	if err != nil {
		audit = PrivilegeAudit{
			Profile: profile,
			Status:  StatusWarn,
			Message: fmt.Sprintf("unable to inspect assigned privileges: %v", err),
		}
		if required, rerr := RequiredPrivileges(profile); rerr == nil {
			audit.Required = required
		}
		if d.Options.Strict {
			audit.Status = StatusFail
			audit.Message = fmt.Sprintf("strict mode: unable to inspect assigned privileges: %v", err)
		}
		check.Status = audit.Status
		check.Message = audit.Message
		check.Details = map[string]any{"profile": string(profile), "error": err.Error()}
		return check, &audit
	}
	snapshotRequired := d.Options.requireSnapshots() && (profile == ProfileCSI || profile == ProfileDual)
	var extraAllowed []string
	if snapshotRequired {
		// Explicitly enabled snapshot grants are part of the allowed set; when
		// snapshot support is disabled they are reported as excess grants.
		extraAllowed = []string{"PRIVILEGE_SNAPSHOT_READ", "PRIVILEGE_SNAPSHOT_WRITE"}
	}
	audit = AuditPrivileges(granted, profile, d.Options.Strict, extraAllowed...)
	if snapshotRequired {
		present := make(map[string]struct{}, len(granted))
		for _, p := range granted {
			if p = strings.TrimSpace(p); p != "" {
				present[p] = struct{}{}
			}
		}
		var missingSnapshots []string
		for _, p := range extraAllowed {
			if _, ok := present[p]; !ok {
				missingSnapshots = append(missingSnapshots, p)
			}
		}
		if len(missingSnapshots) > 0 {
			audit.Missing = append(audit.Missing, missingSnapshots...)
			sort.Strings(audit.Missing)
			audit.Required = append(audit.Required, extraAllowed...)
			sort.Strings(audit.Required)
			audit.Status = StatusFail
			audit.Message = fmt.Sprintf("missing %d required privilege(s): %s", len(audit.Missing), strings.Join(audit.Missing, ", "))
			if len(audit.OverlyBroad) > 0 {
				audit.Message += fmt.Sprintf("; overly broad privileges present: %s", strings.Join(audit.OverlyBroad, ", "))
			}
		}
	}
	check.Status = audit.Status
	check.Message = audit.Message
	check.Details = map[string]any{
		"profile":      string(audit.Profile),
		"required":     audit.Required,
		"granted":      audit.Granted,
		"missing":      audit.Missing,
		"dangerous":    audit.Dangerous,
		"overly_broad": audit.OverlyBroad,
	}
	return check, &audit
}

func (d *Doctor) checkTLS(ctx context.Context) (Check, *TLSCheck) {
	check := Check{ID: "tls", Name: "TLS & Security Posture Check"}
	info, err := d.activeProbe().TLSInfo(ctx)
	out := &TLSCheck{Info: info}
	if err != nil {
		out.Status = StatusFail
		out.Message = fmt.Sprintf("failed to inspect TLS posture: %v", err)
		if info.Error == "" {
			info.Error = err.Error()
		}
		out.Info = info
		check.Status = out.Status
		check.Message = out.Message
		check.Details = map[string]any{"error": err.Error()}
		return check, out
	}
	if info.Error != "" {
		out.Status = StatusFail
		out.Message = fmt.Sprintf("TLS handshake/validation error: %s", info.Error)
		check.Status = out.Status
		check.Message = out.Message
		check.Details = tlsDetails(info, out.Minimum)
		return check, out
	}
	scheme := strings.ToLower(strings.TrimSpace(info.Scheme))
	if scheme == "" && info.Endpoint != "" {
		if strings.Contains(info.Endpoint, "://") {
			if u, perr := url.Parse(info.Endpoint); perr == nil {
				scheme = strings.ToLower(u.Scheme)
			}
		}
	}
	if scheme != "https" {
		out.Status = StatusFail
		out.Message = fmt.Sprintf("endpoint scheme must be HTTPS, got %q", scheme)
		check.Status = out.Status
		check.Message = out.Message
		check.Details = tlsDetails(info, out.Minimum)
		return check, out
	}
	version := effectiveTLSVersion(info)
	minVersion := uint16(tls.VersionTLS12)
	out.Minimum = "TLS1.2"
	if d.Options.Strict {
		minVersion = tls.VersionTLS13
		out.Minimum = "TLS1.3"
	}
	status := StatusPass
	messages := make([]string, 0, 3)
	if version == 0 || version < minVersion {
		status = StatusFail
		messages = append(messages, fmt.Sprintf("TLS version %s is below required %s", tlsVersionLabel(version), out.Minimum))
	}
	if info.InsecureSkipVerify {
		msg := "TLS certificate verification is disabled (insecureSkipVerify=true)"
		if d.Options.Strict {
			status = worseStatus(status, StatusFail)
		} else {
			status = worseStatus(status, StatusWarn)
		}
		messages = append(messages, msg)
	} else if !info.Verified {
		status = StatusFail
		messages = append(messages, "TLS certificate chain could not be verified")
	}
	if info.Expired || (!info.NotAfter.IsZero() && time.Now().After(info.NotAfter)) {
		status = StatusFail
		messages = append(messages, "TLS certificate is expired")
	}
	out.Status = status
	if len(messages) == 0 {
		messages = append(messages, fmt.Sprintf("HTTPS with verified certificate chain using %s", tlsVersionLabel(version)))
	}
	out.Message = strings.Join(messages, "; ")
	check.Status = status
	check.Message = out.Message
	check.Details = tlsDetails(info, out.Minimum)
	return check, out
}

func effectiveTLSVersion(info TLSInfo) uint16 {
	if info.TLSVersion != 0 {
		return info.TLSVersion
	}
	if info.Version == "" {
		return 0
	}
	v := strings.ToLower(strings.TrimSpace(info.Version))
	v = strings.ReplaceAll(v, " ", "")
	v = strings.TrimPrefix(v, "tls")
	v = strings.TrimPrefix(v, "v")
	switch v {
	case "1.3", "13":
		return tls.VersionTLS13
	case "1.2", "12":
		return tls.VersionTLS12
	case "1.1", "11":
		return tls.VersionTLS11
	case "1.0", "10":
		return tls.VersionTLS10
	default:
		return 0
	}
}

func tlsVersionLabel(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	case 0:
		return "unknown"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func tlsDetails(info TLSInfo, minimum string) map[string]any {
	version := effectiveTLSVersion(info)
	return map[string]any{
		"scheme":               info.Scheme,
		"endpoint":             info.Endpoint,
		"tls_version":          tlsVersionLabel(version),
		"minimum_version":      minimum,
		"cipher_suite":         info.CipherSuite,
		"verified":             info.Verified,
		"insecure_skip_verify": info.InsecureSkipVerify,
		"expired":              info.Expired,
		"error":                info.Error,
	}
}

// RunDoctor is the package-level convenience wrapper for Doctor.Run.
func RunDoctor(ctx context.Context, probe any, opts ...Options) (*Report, error) {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	return New(probe, o).Run(ctx)
}

// Preflight runs the same non-mutating checks as RunDoctor.
func Preflight(ctx context.Context, probe any, opts ...Options) (*Report, error) {
	return RunDoctor(ctx, probe, opts...)
}

// RunPreflight is an alias for Preflight.
func RunPreflight(ctx context.Context, probe any, opts ...Options) (*Report, error) {
	return RunDoctor(ctx, probe, opts...)
}

// ---------------------------------------------------------------------------
// HTTP/JSON ClusterProbe implementation
// ---------------------------------------------------------------------------

// HTTPProbeConfig configures the read-only HTTP/JSON cluster probe.
//
// Authentication with Username/Password creates an authentication session via
// POST /v1/session/login (a server-side side effect) and may re-login when a
// supplied token returns HTTP 401. For strictly GET-only invocations set
// GetOnly=true together with a pre-issued Token; password login is then
// rejected before any request is sent.
type HTTPProbeConfig struct {
	Endpoint           string
	RESTPort           string
	Token              string
	Username           string
	Password           string
	CAFile             string
	CABundlePEM        []byte
	InsecureSkipVerify bool
	Timeout            time.Duration
	UserAgent          string
	ProbeBucket        string
	PrivilegesPath     string
	LogsPath           string
	HTTPClient         *http.Client
	GetOnly            bool
}

// HTTPProbe is a read-only Qumulo REST/JSON ClusterProbe implementation.
// Password mode creates an authentication session and must not be used for a
// GET-only invocation; supply a pre-issued token with GetOnly instead.
type HTTPProbe struct {
	cfg       HTTPProbeConfig
	baseURL   *url.URL
	client    *http.Client
	tlsConfig *tls.Config
	timeout   time.Duration

	mu        sync.Mutex
	bearer    string
	lastTLS   *tls.ConnectionState
	lastNotAf time.Time
}

// HTTPClusterProbe is an alias for HTTPProbe.
type HTTPClusterProbe = HTTPProbe

// NewHTTPProbe constructs an HTTPProbe. It accepts HTTPProbeConfig values or
// pointers, or an endpoint string plus an optional config.
func NewHTTPProbe(args ...any) (*HTTPProbe, error) {
	var cfg HTTPProbeConfig
	for _, arg := range args {
		switch v := arg.(type) {
		case nil:
		case HTTPProbeConfig:
			cfg = mergeHTTPProbeConfig(cfg, v)
		case *HTTPProbeConfig:
			if v != nil {
				cfg = mergeHTTPProbeConfig(cfg, *v)
			}
		case string:
			if v != "" {
				cfg.Endpoint = v
			}
		default:
			return nil, fmt.Errorf("doctor: unsupported HTTP probe argument %T", arg)
		}
	}
	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" {
		return nil, fmt.Errorf("doctor: endpoint is required")
	}
	if !strings.Contains(rawEndpoint, "://") {
		rawEndpoint = "https://" + rawEndpoint
	}
	u, err := url.Parse(rawEndpoint)
	if err != nil {
		return nil, fmt.Errorf("doctor: parse endpoint: %w", err)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("doctor: endpoint has no hostname")
	}
	if u.User != nil {
		return nil, fmt.Errorf("doctor: endpoint must not contain credentials")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		return nil, fmt.Errorf("doctor: endpoint must use HTTPS (plain HTTP is not allowed)")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("doctor: endpoint must not contain a path")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, fmt.Errorf("doctor: endpoint must not contain a query or fragment")
	}
	if cfg.GetOnly {
		if strings.TrimSpace(cfg.Token) == "" {
			return nil, fmt.Errorf("doctor: GET-only mode requires a pre-issued token (--token / QUMULO_TOKEN)")
		}
		if strings.TrimSpace(cfg.Username) != "" || strings.TrimSpace(cfg.Password) != "" {
			return nil, fmt.Errorf("doctor: GET-only mode forbids username/password because password login creates a session")
		}
	}
	port := u.Port()
	if port == "" {
		port = strings.TrimSpace(cfg.RESTPort)
	}
	if port == "" {
		port = "8000"
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return nil, fmt.Errorf("doctor: invalid REST port %q", port)
	}
	u.Host = net.JoinHostPort(u.Hostname(), port)
	u.Scheme = scheme
	u.Path = ""
	u.RawQuery = ""
	u.Fragment = ""
	cfg.Endpoint = u.String()
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "qumulo-doctor/1.0"
	}
	if cfg.ProbeBucket == "" {
		cfg.ProbeBucket = "qumulo-doctor-probe"
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec // explicit opt-in
	}
	if hostname := u.Hostname(); hostname != "" {
		tlsCfg.ServerName = hostname
	}
	var caPEM []byte
	if len(cfg.CABundlePEM) > 0 {
		caPEM = append(caPEM, cfg.CABundlePEM...)
	}
	if strings.TrimSpace(cfg.CAFile) != "" {
		filePEM, readErr := os.ReadFile(cfg.CAFile)
		if readErr != nil {
			return nil, fmt.Errorf("doctor: read CA file: %w", readErr)
		}
		caPEM = append(caPEM, filePEM...)
	}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("doctor: parse CA bundle PEM")
		}
		tlsCfg.RootCAs = pool
	}
	p := &HTTPProbe{
		cfg:       cfg,
		baseURL:   u,
		tlsConfig: tlsCfg,
		timeout:   cfg.Timeout,
		bearer:    strings.TrimSpace(cfg.Token),
	}
	if cfg.HTTPClient != nil {
		client, clientErr := cloneProbeHTTPClient(cfg.HTTPClient, tlsCfg, cfg.Timeout, u.Hostname())
		if clientErr != nil {
			return nil, clientErr
		}
		p.client = client
	} else {
		transport := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig:       tlsCfg,
		}
		p.client = &http.Client{Transport: transport, Timeout: cfg.Timeout, CheckRedirect: denyProbeRedirects}
	}
	return p, nil
}

func denyProbeRedirects(*http.Request, []*http.Request) error {
	return errors.New("doctor: redirects are disabled for authenticated probes")
}

// cloneProbeHTTPClient copies the caller's client, disables redirects so a
// 307/308 cannot replay credentials to another origin, and enforces the
// configured TLS minimum during the handshake without mutating the caller.
func cloneProbeHTTPClient(base *http.Client, tlsCfg *tls.Config, timeout time.Duration, host string) (*http.Client, error) {
	cp := *base
	cp.CheckRedirect = denyProbeRedirects
	if cp.Timeout <= 0 {
		cp.Timeout = timeout
	}
	switch tr := base.Transport.(type) {
	case nil:
		cp.Transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig:       tlsCfg.Clone(),
		}
	case *http.Transport:
		cloned := tr.Clone()
		if cloned.TLSClientConfig == nil {
			cloned.TLSClientConfig = tlsCfg.Clone()
		} else {
			cloned.TLSClientConfig = cloned.TLSClientConfig.Clone()
			if cloned.TLSClientConfig.MinVersion < tls.VersionTLS12 {
				cloned.TLSClientConfig.MinVersion = tls.VersionTLS12
			}
			if cloned.TLSClientConfig.ServerName == "" {
				cloned.TLSClientConfig.ServerName = host
			}
		}
		cp.Transport = cloned
	}
	return &cp, nil
}

// NewHTTPClusterProbe is an alias for NewHTTPProbe.
func NewHTTPClusterProbe(args ...any) (*HTTPProbe, error) {
	return NewHTTPProbe(args...)
}

// NewClusterProbe is an alias for NewHTTPProbe.
func NewClusterProbe(args ...any) (*HTTPProbe, error) { return NewHTTPProbe(args...) }

// NewProbe is an alias for NewHTTPProbe.
func NewProbe(args ...any) (*HTTPProbe, error) { return NewHTTPProbe(args...) }

// Version aliases.
func (p *HTTPProbe) GetVersion(ctx context.Context) (string, error) {
	return p.Version(ctx)
}
func (p *HTTPProbe) ClusterVersion(ctx context.Context) (string, error) {
	return p.Version(ctx)
}

// Privilege aliases.
func (p *HTTPProbe) GetPrivileges(ctx context.Context) ([]string, error) {
	return p.AssignedPrivileges(ctx)
}
func (p *HTTPProbe) Privileges(ctx context.Context) ([]string, error) {
	return p.AssignedPrivileges(ctx)
}

// TLS aliases.
func (p *HTTPProbe) GetTLSInfo(ctx context.Context) (TLSInfo, error) {
	return p.TLSInfo(ctx)
}
func (p *HTTPProbe) TLS(ctx context.Context) (TLSInfo, error) {
	return p.TLSInfo(ctx)
}

// If-Match and log aliases.
func (p *HTTPProbe) ProbeIfMatch(ctx context.Context, bucket string) (IfMatchResult, error) {
	return p.CheckIfMatch(ctx, bucket)
}
func (p *HTTPProbe) GetLogs(ctx context.Context) ([]string, error) {
	return p.Logs(ctx)
}

func mergeHTTPProbeConfig(base, overlay HTTPProbeConfig) HTTPProbeConfig {
	if overlay.Endpoint != "" {
		base.Endpoint = overlay.Endpoint
	}
	if overlay.RESTPort != "" {
		base.RESTPort = overlay.RESTPort
	}
	if overlay.Token != "" {
		base.Token = overlay.Token
	}
	if overlay.Username != "" {
		base.Username = overlay.Username
	}
	if overlay.Password != "" {
		base.Password = overlay.Password
	}
	if overlay.CAFile != "" {
		base.CAFile = overlay.CAFile
	}
	if overlay.CABundlePEM != nil {
		base.CABundlePEM = overlay.CABundlePEM
	}
	if overlay.InsecureSkipVerify {
		base.InsecureSkipVerify = true
	}
	if overlay.Timeout != 0 {
		base.Timeout = overlay.Timeout
	}
	if overlay.UserAgent != "" {
		base.UserAgent = overlay.UserAgent
	}
	if overlay.ProbeBucket != "" {
		base.ProbeBucket = overlay.ProbeBucket
	}
	if overlay.PrivilegesPath != "" {
		base.PrivilegesPath = overlay.PrivilegesPath
	}
	if overlay.LogsPath != "" {
		base.LogsPath = overlay.LogsPath
	}
	if overlay.HTTPClient != nil {
		base.HTTPClient = overlay.HTTPClient
	}
	if overlay.GetOnly {
		base.GetOnly = true
	}
	return base
}

type probeResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	TLS        *tls.ConnectionState
}

func (p *HTTPProbe) requireHTTPS() error {
	if p == nil || p.baseURL == nil {
		return errors.New("doctor: probe endpoint is not configured")
	}
	if !strings.EqualFold(p.baseURL.Scheme, "https") {
		return fmt.Errorf("doctor: refusing request to non-HTTPS endpoint %q", p.baseURL.Scheme)
	}
	return nil
}

func validateProbeTLSState(state *tls.ConnectionState) error {
	if state != nil && state.Version < tls.VersionTLS12 {
		return fmt.Errorf("doctor: TLS handshake negotiated %s below required TLS1.2", tlsVersionLabel(state.Version))
	}
	return nil
}

func (p *HTTPProbe) ensureBearer(ctx context.Context) (string, error) {
	p.mu.Lock()
	token := p.bearer
	p.mu.Unlock()
	if token != "" {
		return token, nil
	}
	if p.cfg.GetOnly {
		return "", errors.New("doctor: GET-only mode requires a pre-issued token")
	}
	if strings.TrimSpace(p.cfg.Username) == "" || strings.TrimSpace(p.cfg.Password) == "" {
		return "", nil
	}
	if err := p.login(ctx); err != nil {
		return "", err
	}
	p.mu.Lock()
	token = p.bearer
	p.mu.Unlock()
	return token, nil
}

func (p *HTTPProbe) login(ctx context.Context) error {
	if err := p.requireHTTPS(); err != nil {
		return err
	}
	if p.cfg.GetOnly {
		return errors.New("doctor: GET-only mode forbids password session login")
	}
	body, err := json.Marshal(map[string]string{
		"username": p.cfg.Username,
		"password": p.cfg.Password,
	})
	if err != nil {
		return err
	}
	u := *p.baseURL
	u.Path = "/v1/session/login"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", p.cfg.UserAgent)
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("doctor: login request: %w", err)
	}
	defer resp.Body.Close()
	if err := validateProbeTLSState(resp.TLS); err != nil {
		return err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	p.recordTLS(resp.TLS)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("doctor: login returned HTTP %d", resp.StatusCode)
	}
	var decoded struct {
		BearerToken string `json:"bearer_token"`
		Token       string `json:"token"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return fmt.Errorf("doctor: decode login response: %w", err)
	}
	token := decoded.BearerToken
	if token == "" {
		token = decoded.Token
	}
	if token == "" {
		return fmt.Errorf("doctor: login response did not contain a bearer token")
	}
	p.mu.Lock()
	p.bearer = token
	p.mu.Unlock()
	return nil
}

func (p *HTTPProbe) recordTLS(state *tls.ConnectionState) {
	if state == nil {
		return
	}
	p.mu.Lock()
	cp := *state
	p.lastTLS = &cp
	if len(state.PeerCertificates) > 0 {
		p.lastNotAf = state.PeerCertificates[0].NotAfter
	}
	p.mu.Unlock()
}

func (p *HTTPProbe) do(ctx context.Context, path string, headers http.Header) (*probeResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := p.requireHTTPS(); err != nil {
		return nil, err
	}
	u := *p.baseURL
	u.Path = path
	u.RawQuery = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", p.cfg.UserAgent)
	for k, values := range headers {
		for _, v := range values {
			req.Header.Add(k, v)
		}
	}
	token, err := p.ensureBearer(ctx)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	if err := validateProbeTLSState(resp.TLS); err != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && !p.cfg.GetOnly && strings.TrimSpace(p.cfg.Password) != "" {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if loginErr := p.login(ctx); loginErr == nil {
			req2, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
			if reqErr != nil {
				return nil, reqErr
			}
			req2.Header = req.Header.Clone()
			p.mu.Lock()
			newToken := p.bearer
			p.mu.Unlock()
			if newToken != "" {
				req2.Header.Set("Authorization", "Bearer "+newToken)
			}
			resp, err = p.client.Do(req2)
			if err != nil {
				return nil, err
			}
			if err := validateProbeTLSState(resp.TLS); err != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
				resp.Body.Close()
				return nil, err
			}
		}
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	p.recordTLS(resp.TLS)
	if readErr != nil && resp.StatusCode < 400 {
		return nil, fmt.Errorf("doctor: read response from %s: %w", path, readErr)
	}
	return &probeResponse{
		StatusCode: resp.StatusCode,
		Header:     resp.Header.Clone(),
		Body:       body,
		TLS:        resp.TLS,
	}, nil
}

// Version performs a read-only GET /v1/version.
func (p *HTTPProbe) Version(ctx context.Context) (string, error) {
	resp, err := p.do(ctx, "/v1/version", nil)
	if err != nil {
		return "", fmt.Errorf("doctor: GET /v1/version: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("doctor: GET /v1/version returned HTTP %d", resp.StatusCode)
	}
	var decoded struct {
		RevisionID string `json:"revision_id"`
		Version    string `json:"version"`
		Revision   string `json:"revision"`
		Build      string `json:"build"`
	}
	if err := json.Unmarshal(resp.Body, &decoded); err == nil {
		for _, candidate := range []string{decoded.RevisionID, decoded.Version, decoded.Revision, decoded.Build} {
			if strings.TrimSpace(candidate) != "" {
				return strings.TrimSpace(candidate), nil
			}
		}
	}
	// Some test doubles and API revisions return a bare JSON string.
	var bare string
	if err := json.Unmarshal(resp.Body, &bare); err == nil && strings.TrimSpace(bare) != "" {
		return strings.TrimSpace(bare), nil
	}
	return "", fmt.Errorf("doctor: /v1/version response did not include a Core version")
}

func isStrongETag(etag string) bool {
	etag = strings.TrimSpace(etag)
	return etag != "" && !strings.HasPrefix(etag, "W/") && !strings.HasPrefix(etag, "w/")
}

// CheckIfMatch performs read-only GET/conditional-GET header probing of the
// actual bucket policy resource. It never sends a mutating method and never
// reports write qualification: a 412 from a GET does not prove that a policy
// PUT rejects stale validators, so the result is always inconclusive until
// the documented disposable-bucket PUT test qualifies the Core build.
func (p *HTTPProbe) CheckIfMatch(ctx context.Context, bucket string) (IfMatchResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(bucket) == "" {
		bucket = p.cfg.ProbeBucket
	}
	if strings.TrimSpace(bucket) == "" {
		return IfMatchResult{
			Status: IfMatchInconclusive,
			Reason: "no probe bucket configured for read-only policy resource probe",
		}, nil
	}
	path := "/v1/s3/buckets/" + url.PathEscape(bucket) + "/policy"
	result := IfMatchResult{
		Status:    IfMatchInconclusive,
		ProbePath: path,
	}
	resp, err := p.do(ctx, path, nil)
	if err != nil {
		result.Reason = fmt.Sprintf("read-only policy GET failed: %v", err)
		return result, nil
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		result.Reason = fmt.Sprintf("HTTP %d from non-mutating GET %s", resp.StatusCode, path)
		return result, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.Reason = fmt.Sprintf("GET %s returned HTTP %d", path, resp.StatusCode)
		return result, nil
	}
	etag := resp.Header.Get("ETag")
	result.ETagPresent = isStrongETag(etag)
	if !result.ETagPresent {
		if etag == "" {
			result.Reason = "policy resource returned no ETag; write enforcement remains inconclusive (run the documented disposable-bucket policy PUT test on this Core build)"
		} else {
			result.Reason = "policy resource returned only a weak or empty ETag; write enforcement remains inconclusive (run the documented disposable-bucket policy PUT test on this Core build)"
		}
		return result, nil
	}
	condHeaders := make(http.Header)
	condHeaders.Set("If-Match", `"qumulo-doctor-stale-validator"`)
	condResp, condErr := p.do(ctx, path, condHeaders)
	if condErr != nil {
		result.Reason = fmt.Sprintf("conditional GET of policy resource failed: %v; write enforcement remains inconclusive", condErr)
		return result, nil
	}
	result.Conditional = true
	switch {
	case condResp.StatusCode == http.StatusPreconditionFailed:
		result.Reason = "read-only policy GET rejected stale If-Match with HTTP 412, but write enforcement requires the documented disposable-bucket policy PUT test on this Core build"
	case condResp.StatusCode >= 200 && condResp.StatusCode < 300:
		result.Reason = fmt.Sprintf("read-only policy GET accepted stale If-Match with HTTP %d; write enforcement requires the documented disposable-bucket policy PUT test on this Core build", condResp.StatusCode)
	default:
		result.Reason = fmt.Sprintf("conditional GET of policy resource returned HTTP %d; write enforcement remains inconclusive", condResp.StatusCode)
	}
	return result, nil
}

// AssignedPrivileges queries the authenticated session identity endpoint and
// decodes its typed privileges array. Cluster-wide role and privilege catalogs
// are never treated as effective grants. When PrivilegesPath is configured
// only that path is queried, but the response must still contain the typed
// privileges array.
func (p *HTTPProbe) AssignedPrivileges(ctx context.Context) ([]string, error) {
	path := strings.TrimSpace(p.cfg.PrivilegesPath)
	if path == "" {
		path = "/v1/session/who-am-i"
	}
	resp, err := p.do(ctx, path, nil)
	if err != nil {
		return nil, fmt.Errorf("doctor: inspect effective privileges: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("doctor: GET %s returned HTTP %d", path, resp.StatusCode)
	}
	var decoded struct {
		Privileges *[]string `json:"privileges"`
	}
	if err := json.Unmarshal(resp.Body, &decoded); err != nil {
		return nil, fmt.Errorf("doctor: decode effective privileges from %s: %w", path, err)
	}
	if decoded.Privileges == nil {
		return nil, fmt.Errorf("doctor: %s response did not establish effective privileges (missing typed privileges array)", path)
	}
	seen := make(map[string]struct{}, len(*decoded.Privileges))
	out := make([]string, 0, len(*decoded.Privileges))
	for _, raw := range *decoded.Privileges {
		pv := strings.TrimSpace(raw)
		if pv == "" {
			continue
		}
		if pv != "*" && !strings.HasPrefix(pv, "PRIVILEGE_") {
			return nil, fmt.Errorf("doctor: %s returned unexpected privilege value %q; effective grants cannot be established", path, pv)
		}
		if _, dup := seen[pv]; dup {
			continue
		}
		seen[pv] = struct{}{}
		out = append(out, pv)
	}
	sort.Strings(out)
	return out, nil
}

// TLSInfo returns the observed TLS state from a read-only GET /v1/version.
func (p *HTTPProbe) TLSInfo(ctx context.Context) (TLSInfo, error) {
	info := TLSInfo{
		Endpoint:           p.baseURL.Hostname(),
		Scheme:             strings.ToLower(p.baseURL.Scheme),
		InsecureSkipVerify: p.cfg.InsecureSkipVerify,
		ServerName:         p.baseURL.Hostname(),
	}
	if info.Scheme != "https" {
		return info, nil
	}
	resp, err := p.do(ctx, "/v1/version", nil)
	if err != nil {
		info.Error = err.Error()
		return info, fmt.Errorf("doctor: TLS probe: %w", err)
	}
	state := resp.TLS
	if state == nil {
		p.mu.Lock()
		if p.lastTLS != nil {
			cp := *p.lastTLS
			state = &cp
		}
		p.mu.Unlock()
	}
	if state == nil {
		info.Error = "no TLS connection state observed"
		return info, nil
	}
	info.TLSVersion = state.Version
	info.TLSVersionName = tlsVersionLabel(state.Version)
	info.Version = info.TLSVersionName
	info.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	info.VerifiedChains = len(state.VerifiedChains)
	info.Verified = len(state.VerifiedChains) > 0 && !p.cfg.InsecureSkipVerify
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.NotAfter = cert.NotAfter
		info.Expired = time.Now().After(cert.NotAfter)
	}
	return info, nil
}

// Logs fetches sanitized-by-caller diagnostic log text from LogsPath when
// available; missing or forbidden log endpoints are non-fatal.
func (p *HTTPProbe) Logs(ctx context.Context) ([]string, error) {
	path := strings.TrimSpace(p.cfg.LogsPath)
	if path == "" {
		path = "/v1/audit/logs/"
	}
	resp, err := p.do(ctx, path, nil)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil
	}
	text := string(resp.Body)
	lines := strings.Split(text, "\n")
	if len(lines) > 2000 {
		lines = lines[:2000]
	}
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
	}
	return lines, nil
}

// Diagnostics returns a small map of read-only diagnostic fields.
func (p *HTTPProbe) Diagnostics(ctx context.Context) (map[string]string, error) {
	out := p.ConfigSummary()
	if version, err := p.Version(ctx); err == nil {
		out["version"] = version
	}
	return out, nil
}

// ConfigSummary returns non-secret configuration fields. Callers must still
// sanitize endpoint/IP values before emitting a support bundle when IP
// redaction is enabled.
func (p *HTTPProbe) ConfigSummary() map[string]string {
	return map[string]string{
		"endpoint":                 p.baseURL.Hostname(),
		"scheme":                   p.baseURL.Scheme,
		"rest_port":                p.baseURL.Port(),
		"insecure_skip_tls_verify": strconv.FormatBool(p.cfg.InsecureSkipVerify),
		"probe_bucket":             p.cfg.ProbeBucket,
	}
}

// RedactionSecrets returns the configured and issued credential material that
// support-bundle redaction must replace literally.
func (p *HTTPProbe) RedactionSecrets() []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	candidates := []string{p.cfg.Token, p.cfg.Password, p.bearer}
	out := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, s := range candidates {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// ---------------------------------------------------------------------------
// Support bundle generation and redaction
// ---------------------------------------------------------------------------

// SupportBundleOptions configures support-bundle collection.
type SupportBundleOptions struct {
	Probe     any
	Options   Options
	RedactIPs bool
	Config    map[string]string
	// Logs, LogLines and probe-provided free-form logs are omitted from the
	// bundle unless IncludeLogs is explicitly set. Free-form logs cannot be
	// guaranteed to be safely sanitized.
	Logs        map[string]string
	LogLines    []string
	Extra       map[string]string
	Secrets     []string
	IncludeLogs bool
}

// SupportBundle is the deterministic in-memory support-bundle contents.
type SupportBundle struct {
	Report      *Report           `json:"report"`
	Version     string            `json:"version"`
	Config      map[string]string `json:"config"`
	Logs        []string          `json:"logs"`
	Diagnostics map[string]string `json:"diagnostics,omitempty"`
}

func parseBundleArgs(args ...any) (SupportBundleOptions, error) {
	var opts SupportBundleOptions
	for _, arg := range args {
		switch v := arg.(type) {
		case nil:
		case SupportBundleOptions:
			if opts.Probe == nil && v.Probe != nil {
				if p, ok := adaptProbe(v.Probe); ok {
					opts.Probe = p
				} else {
					return opts, fmt.Errorf("doctor: unsupported support bundle probe %T", v.Probe)
				}
				opts.Options = v.Options
			} else {
				opts.Options = v.Options
			}
			if v.RedactIPs {
				opts.RedactIPs = true
			}
			if v.Config != nil {
				opts.Config = v.Config
			}
			if v.Logs != nil {
				opts.Logs = v.Logs
			}
			if len(v.LogLines) > 0 {
				opts.LogLines = append(opts.LogLines, v.LogLines...)
			}
			if v.Extra != nil {
				opts.Extra = v.Extra
			}
			if len(v.Secrets) > 0 {
				opts.Secrets = append(opts.Secrets, v.Secrets...)
			}
			if v.IncludeLogs {
				opts.IncludeLogs = true
			}
		case *SupportBundleOptions:
			if v != nil {
				parsed, _ := parseBundleArgs(*v)
				if parsed.Probe != nil {
					opts.Probe = parsed.Probe
				}
				opts.Options = parsed.Options
				if parsed.RedactIPs {
					opts.RedactIPs = true
				}
				if parsed.Config != nil {
					opts.Config = parsed.Config
				}
				if parsed.Logs != nil {
					opts.Logs = parsed.Logs
				}
				if len(parsed.LogLines) > 0 {
					opts.LogLines = append(opts.LogLines, parsed.LogLines...)
				}
				if parsed.Extra != nil {
					opts.Extra = parsed.Extra
				}
				if len(parsed.Secrets) > 0 {
					opts.Secrets = append(opts.Secrets, parsed.Secrets...)
				}
				if parsed.IncludeLogs {
					opts.IncludeLogs = true
				}
			}
		case Options:
			opts.Options = v
		case *Options:
			if v != nil {
				opts.Options = *v
			}
		case ClusterProbe:
			opts.Probe = v
		case []string:
			opts.LogLines = append(opts.LogLines, v...)
		default:
			if p, ok := adaptProbe(arg); ok {
				opts.Probe = p
				continue
			}
			return opts, fmt.Errorf("doctor: unsupported support bundle argument %T", arg)
		}
	}
	if opts.Probe == nil {
		return opts, fmt.Errorf("doctor: support bundle requires a cluster probe")
	}
	return opts, nil
}

// allowedBundleFields is the allowlist of structured configuration and
// diagnostic keys serialized in a support bundle. Unknown fields, including
// credential-like keys, are omitted before serialization.
var allowedBundleFields = map[string]struct{}{
	"endpoint":                 {},
	"configured_endpoint":      {},
	"scheme":                   {},
	"rest_port":                {},
	"insecure_skip_tls_verify": {},
	"probe_bucket":             {},
	"version":                  {},
	"driver":                   {},
	"mode":                     {},
	"node_id":                  {},
}

func filterAllowedBundleMap(in map[string]string, redactIPs bool, secrets []string) map[string]string {
	out := make(map[string]string)
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, ok := allowedBundleFields[k]; !ok {
			continue
		}
		out[k] = RedactStringWithSecrets(in[k], redactIPs, secrets...)
	}
	return out
}

func looksSensitiveBundleKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, token := range []string{"secret", "token", "password", "passwd", "credential", "authorization", "cookie", "grant", "access_key", "accesskey", "api_key", "apikey"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func collectBundleSecrets(probe any, opts SupportBundleOptions) []string {
	raw := make([]string, 0, len(opts.Secrets)+8)
	raw = append(raw, opts.Secrets...)
	for _, m := range []map[string]string{opts.Config, opts.Extra} {
		for k, v := range m {
			if v != "" && looksSensitiveBundleKey(k) {
				raw = append(raw, v)
			}
		}
	}
	if sp, ok := probe.(interface{ RedactionSecrets() []string }); ok {
		raw = append(raw, sp.RedactionSecrets()...)
	}
	if opts.Probe != nil && opts.Probe != probe {
		if sp, ok := opts.Probe.(interface{ RedactionSecrets() []string }); ok {
			raw = append(raw, sp.RedactionSecrets()...)
		}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// CollectSupportBundle builds the deterministic support-bundle structure
// without archiving it. Structured fields are restricted to an allowlist and
// secrets and, when RedactIPs is true, internal IPs are redacted from all
// collected content. Free-form logs are omitted unless IncludeLogs is set.
func CollectSupportBundle(ctx context.Context, args ...any) (*SupportBundle, error) {
	opts, err := parseBundleArgs(args...)
	if err != nil {
		return nil, err
	}
	probe, ok := adaptProbe(opts.Probe)
	if !ok {
		return nil, fmt.Errorf("doctor: support bundle requires a cluster probe")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	report, err := RunDoctor(ctx, probe, opts.Options)
	if err != nil {
		return nil, err
	}
	version := ""
	if report.Version != nil {
		version = report.Version.Version
	}
	if version == "" {
		if v, verr := probe.Version(ctx); verr == nil {
			version = v
		}
	}
	configRaw := make(map[string]string)
	if v, ok := probe.(ConfigSummaryProvider); ok {
		for k, val := range v.ConfigSummary() {
			configRaw[k] = val
		}
	}
	for k, v := range opts.Config {
		configRaw[k] = v
	}
	for k, v := range opts.Extra {
		configRaw[k] = v
	}
	if opts.Options.Endpoint != "" {
		configRaw["configured_endpoint"] = opts.Options.Endpoint
	}
	diagnosticsRaw := make(map[string]string)
	if v, ok := probe.(DiagnosticProvider); ok {
		if d, derr := v.Diagnostics(ctx); derr == nil {
			for k, val := range d {
				diagnosticsRaw[k] = val
			}
		}
	}
	logs := make([]string, 0)
	if opts.IncludeLogs {
		if v, ok := probe.(LogProvider); ok {
			if lines, lerr := v.Logs(ctx); lerr == nil {
				logs = append(logs, lines...)
			}
		}
		logs = append(logs, opts.LogLines...)
		if len(opts.Logs) > 0 {
			keys := make([]string, 0, len(opts.Logs))
			for k := range opts.Logs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				lines := strings.Split(opts.Logs[k], "\n")
				for _, line := range lines {
					logs = append(logs, k+": "+line)
				}
			}
		}
	}
	// Collect configured and any newly issued credentials after all probe
	// calls (password mode may have created a session during the checks).
	secrets := collectBundleSecrets(probe, opts)
	config := filterAllowedBundleMap(configRaw, opts.RedactIPs, secrets)
	diagnostics := filterAllowedBundleMap(diagnosticsRaw, opts.RedactIPs, secrets)
	for i := range logs {
		logs[i] = RedactStringWithSecrets(logs[i], opts.RedactIPs, secrets...)
	}
	// Always sanitize the report's diagnostic strings as well.
	sanitizeReport(report, opts.RedactIPs, secrets...)
	return &SupportBundle{
		Report:      report,
		Version:     RedactStringWithSecrets(version, opts.RedactIPs, secrets...),
		Config:      config,
		Logs:        logs,
		Diagnostics: diagnostics,
	}, nil
}

func sanitizeReport(report *Report, redactIPs bool, secrets ...string) {
	if report == nil {
		return
	}
	for i := range report.Checks {
		report.Checks[i].Message = RedactStringWithSecrets(report.Checks[i].Message, redactIPs, secrets...)
		if len(report.Checks[i].Details) > 0 {
			sanitized := make(map[string]any, len(report.Checks[i].Details))
			for k, v := range report.Checks[i].Details {
				sanitized[k] = sanitizeAny(v, redactIPs, secrets...)
			}
			report.Checks[i].Details = sanitized
		}
	}
	if report.IfMatch != nil {
		report.IfMatch.Reason = RedactStringWithSecrets(report.IfMatch.Reason, redactIPs, secrets...)
		report.IfMatch.ProbePath = RedactStringWithSecrets(report.IfMatch.ProbePath, redactIPs, secrets...)
		report.IfMatch.Evidence = RedactStringWithSecrets(report.IfMatch.Evidence, redactIPs, secrets...)
	}
	if report.Privileges != nil {
		report.Privileges.Message = RedactStringWithSecrets(report.Privileges.Message, redactIPs, secrets...)
	}
	if report.TLS != nil {
		report.TLS.Message = RedactStringWithSecrets(report.TLS.Message, redactIPs, secrets...)
		report.TLS.Info.Endpoint = RedactStringWithSecrets(report.TLS.Info.Endpoint, redactIPs, secrets...)
		report.TLS.Info.ServerName = RedactStringWithSecrets(report.TLS.Info.ServerName, redactIPs, secrets...)
		report.TLS.Info.Error = RedactStringWithSecrets(report.TLS.Info.Error, redactIPs, secrets...)
	}
	if report.Version != nil {
		report.Version.Version = RedactStringWithSecrets(report.Version.Version, redactIPs, secrets...)
		for name, feature := range report.Version.Features {
			feature.Detail = RedactStringWithSecrets(feature.Detail, redactIPs, secrets...)
			report.Version.Features[name] = feature
		}
		for i := range report.Version.FeatureList {
			report.Version.FeatureList[i].Detail = RedactStringWithSecrets(report.Version.FeatureList[i].Detail, redactIPs, secrets...)
		}
	}
	if report.Features != nil {
		for name, feature := range report.Features {
			feature.Detail = RedactStringWithSecrets(feature.Detail, redactIPs, secrets...)
			report.Features[name] = feature
		}
	}
}

func sanitizeAny(v any, redactIPs bool, secrets ...string) any {
	switch x := v.(type) {
	case string:
		return RedactStringWithSecrets(x, redactIPs, secrets...)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = sanitizeAny(val, redactIPs, secrets...)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			out[k] = RedactStringWithSecrets(val, redactIPs, secrets...)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = sanitizeAny(x[i], redactIPs, secrets...)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i := range x {
			out[i] = RedactStringWithSecrets(x[i], redactIPs, secrets...)
		}
		return out
	case map[string]FeatureSupport:
		out := make(map[string]FeatureSupport, len(x))
		for k, feature := range x {
			feature.Detail = RedactStringWithSecrets(feature.Detail, redactIPs, secrets...)
			out[k] = feature
		}
		return out
	default:
		return v
	}
}

// BuildSupportBundle is an alias for CollectSupportBundle.
func BuildSupportBundle(ctx context.Context, args ...any) (*SupportBundle, error) {
	return CollectSupportBundle(ctx, args...)
}

// GenerateSupportBundle returns deterministic tar.gz bytes containing the
// diagnostic report, version, configuration summary, and sanitized logs.
func GenerateSupportBundle(ctx context.Context, args ...any) ([]byte, error) {
	bundle, err := CollectSupportBundle(ctx, args...)
	if err != nil {
		return nil, err
	}
	redactIPs := false
	secrets := []string(nil)
	if opts, perr := parseBundleArgs(args...); perr == nil {
		redactIPs = opts.RedactIPs
		probe, _ := adaptProbe(opts.Probe)
		secrets = collectBundleSecrets(probe, opts)
	}
	return archiveSupportBundle(bundle, redactIPs, secrets...)
}

func archiveSupportBundle(bundle *SupportBundle, redactIPs bool, secrets ...string) ([]byte, error) {
	files := make(map[string][]byte)
	reportBytes, err := json.MarshalIndent(bundle.Report, "", "  ")
	if err != nil {
		return nil, err
	}
	reportBytes = append(reportBytes, '\n')
	files["report.json"] = []byte(RedactStringWithSecrets(string(reportBytes), redactIPs, secrets...))
	versionText := bundle.Version
	if versionText != "" && !strings.HasSuffix(versionText, "\n") {
		versionText += "\n"
	}
	files["version.txt"] = []byte(RedactStringWithSecrets(versionText, redactIPs, secrets...))
	configBytes, err := json.MarshalIndent(bundle.Config, "", "  ")
	if err != nil {
		return nil, err
	}
	configBytes = append(configBytes, '\n')
	files["config.json"] = []byte(RedactStringWithSecrets(string(configBytes), redactIPs, secrets...))
	if len(bundle.Logs) > 0 {
		logText := strings.Join(bundle.Logs, "\n")
		logText += "\n"
		files["logs.txt"] = []byte(RedactStringWithSecrets(logText, redactIPs, secrets...))
	}
	if len(bundle.Diagnostics) > 0 {
		diagBytes, derr := json.MarshalIndent(bundle.Diagnostics, "", "  ")
		if derr != nil {
			return nil, derr
		}
		diagBytes = append(diagBytes, '\n')
		files["diagnostics.json"] = []byte(RedactStringWithSecrets(string(diagBytes), redactIPs, secrets...))
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gz.Header.ModTime = time.Unix(0, 0).UTC()
	gz.Header.OS = 255
	tw := tar.NewWriter(gz)
	fixedTime := time.Unix(0, 0).UTC()
	for _, name := range names {
		content := files[name]
		header := &tar.Header{
			Name:     name,
			Mode:     0o600,
			Size:     int64(len(content)),
			ModTime:  fixedTime,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(header); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return nil, err
		}
		if _, err := tw.Write(content); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var (
	privateKeyRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	urlCredsRE   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^/\s@]+)@`)
	bearerRE     = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s"',;}\]]+`)
	awsKeyRE     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	sensitiveKV  = regexp.MustCompile(`(?i)((?:"?(?:[a-z0-9_.-]*(?:secret|token|password|passwd|credential|cookie|authorization|api[_ -]?key)|grant[_ -]?key|access[_ -]?key(?:[_ -]?id)?|secret[_ -]?access[_ -]?key)"?)\s*[:=]\s*)(?:(?:bearer|basic)\s+)?(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)`)
	ipv4RE       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// RedactString removes secrets (always) and RFC1918/loopback/link-local IPv4
// addresses (when redactIPs is true) from arbitrary text.
func RedactString(input string, redactIPs bool) string {
	return RedactStringWithSecrets(input, redactIPs)
}

// RedactStringWithSecrets removes pattern-detected secrets, every supplied
// configured or issued credential literally, and optionally internal IPv4
// addresses from arbitrary text.
func RedactStringWithSecrets(input string, redactIPs bool, secrets ...string) string {
	if input == "" {
		return input
	}
	out := input
	if len(secrets) > 0 {
		seen := make(map[string]struct{}, len(secrets))
		ordered := make([]string, 0, len(secrets))
		for _, s := range secrets {
			if s == "" {
				continue
			}
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			ordered = append(ordered, s)
		}
		sort.Slice(ordered, func(i, j int) bool {
			if len(ordered[i]) != len(ordered[j]) {
				return len(ordered[i]) > len(ordered[j])
			}
			return ordered[i] < ordered[j]
		})
		for _, secret := range ordered {
			out = strings.ReplaceAll(out, secret, "[REDACTED]")
		}
	}
	out = privateKeyRE.ReplaceAllString(out, "[REDACTED PRIVATE KEY]")
	out = urlCredsRE.ReplaceAllString(out, "${1}[REDACTED]@")
	out = sensitiveKV.ReplaceAllString(out, `${1}"[REDACTED]"`)
	out = bearerRE.ReplaceAllStringFunc(out, func(match string) string {
		parts := strings.SplitN(match, " ", 2)
		if len(parts) == 2 {
			return parts[0] + " [REDACTED]"
		}
		return "[REDACTED]"
	})
	out = awsKeyRE.ReplaceAllString(out, "[REDACTED]")
	out = qumulo.RedactSensitiveText(out)
	if redactIPs {
		out = ipv4RE.ReplaceAllStringFunc(out, func(ip string) string {
			parsed := net.ParseIP(ip)
			if parsed == nil {
				return ip
			}
			if parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsUnspecified() || isCGNAT(parsed) {
				return "[REDACTED_IP]"
			}
			return ip
		})
	}
	return out
}

func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}
