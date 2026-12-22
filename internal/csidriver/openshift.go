package csidriver

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path"
	"strconv"
	"strings"
	"unicode"

	"github.com/Masterminds/semver/v3"
)

// OpenShift API group versions probed during detection.
const (
	OpenShiftSecurityAPIGroupVersion = "security.openshift.io/v1"
	OpenShiftConfigAPIGroupVersion   = "config.openshift.io/v1"
)

// SupportTier classifies an OpenShift cluster into the support bucket used to
// choose SCC posture and operator compatibility metadata.
type SupportTier string

const (
	SupportTierOpenShift422 SupportTier = "supported-4.22"
	SupportTierOpenShift50  SupportTier = "supported-5.0"
	SupportTierLegacy4      SupportTier = "legacy-4.x"
	SupportTierUnsupported  SupportTier = "unsupported"
	SupportTierNonOpenShift SupportTier = "non-openshift"
)

// SCC names recommended by OpenShift detection.
const (
	SCCRestrictedV2  = "restricted-v2"
	SCCQumuloCSINode = "qumulo-csi-node"
)

// Namespace annotation keys written by OpenShift's SCC admission controller.
const (
	AnnotationSCCUIDRange           = "openshift.io/sa.scc.uid-range"
	AnnotationSCCSupplementalGroups = "openshift.io/sa.scc.supplemental-groups"
	AnnotationSCCMCS                = "openshift.io/sa.scc.mcs"
)

// Sentinel errors. Callers should use errors.Is.
var (
	ErrOpenShiftProbe           = errors.New("csidriver: OpenShift discovery probe failed")
	ErrInvalidOpenShiftVersion  = errors.New("csidriver: invalid OpenShift ClusterVersion")
	ErrIncompleteOpenShiftAPI   = errors.New("csidriver: incomplete OpenShift API surface")
	ErrInvalidSCCRange          = errors.New("csidriver: invalid OpenShift SCC range annotation")
	ErrInvalidMCSRange          = errors.New("csidriver: invalid OpenShift MCS annotation")
	ErrInvalidSELinuxContext    = errors.New("csidriver: invalid SELinux context")
	ErrInvalidSELinuxOptionKind = errors.New("csidriver: invalid SELinux mount option kind")
	ErrConflictingSELinuxOption = errors.New("csidriver: conflicting SELinux mount option")
	ErrSELinuxContextRequired   = errors.New("csidriver: SELinux context is required")
	ErrNamespaceIDNotAllocated  = errors.New("csidriver: namespace identity is outside the OpenShift allocation")
	ErrHostPathNotAllowed       = errors.New("csidriver: hostPath is outside the permitted kubelet paths")
)

// DiscoveryProbe abstracts the Kubernetes/OpenShift discovery calls needed by
// OpenShiftDetector so detection can be used with a real client or a fake in
// tests without coupling the CSI driver to a particular client-go discovery
// implementation.
type DiscoveryProbe interface {
	HasAPIGroup(ctx context.Context, groupVersion string) (bool, error)
	ClusterVersion(ctx context.Context) (string, error)
	NamespaceAnnotations(ctx context.Context, ns string) (map[string]string, error)
}

// SCCAssignments holds the recommended SCC for each Qumulo workload.
type SCCAssignments struct {
	COSIController string
	CSIController  string
	CSINode        string
}

// OpenShiftProfile is the result of probing a cluster for OpenShift and
// computing its SCC posture.
type OpenShiftProfile struct {
	Detected    bool
	IsOpenShift bool
	Version     string
	Major       uint64
	Minor       uint64
	Patch       uint64
	SupportTier SupportTier

	SecurityAPIGroupPresent bool
	ConfigAPIGroupPresent   bool

	SCCAssignments SCCAssignments

	// Flat aliases are provided for callers that only need one recommendation.
	COSIControllerSCC string
	CSIControllerSCC  string
	CSINodeSCC        string

	RecommendedSCCs map[string]string
}

// OpenShiftDetector detects OpenShift using a pluggable DiscoveryProbe.
type OpenShiftDetector struct {
	Probe DiscoveryProbe
}

// NewOpenShiftDetector returns a detector backed by probe.
func NewOpenShiftDetector(probe DiscoveryProbe) *OpenShiftDetector {
	return &OpenShiftDetector{Probe: probe}
}

func nonOpenShiftProfile() *OpenShiftProfile {
	return &OpenShiftProfile{
		Detected:        false,
		IsOpenShift:     false,
		SupportTier:     SupportTierNonOpenShift,
		SCCAssignments:  SCCAssignments{},
		RecommendedSCCs: map[string]string{},
	}
}

func recommendedSCCAssignments() SCCAssignments {
	return SCCAssignments{
		COSIController: SCCRestrictedV2,
		CSIController:  SCCRestrictedV2,
		CSINode:        SCCQumuloCSINode,
	}
}

// Detect probes the cluster API surface and ClusterVersion.
//
// A cluster without both security.openshift.io/v1 and config.openshift.io/v1
// is classified as non-openshift. A cluster exposing only one of the two
// groups is treated as an error because it cannot safely support the
// OpenShift-specific SCC and namespace-range behavior.
func (d *OpenShiftDetector) Detect(ctx context.Context) (*OpenShiftProfile, error) {
	if d == nil || d.Probe == nil {
		return nil, fmt.Errorf("%w: discovery probe is nil", ErrOpenShiftProbe)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	hasSecurity, err := d.Probe.HasAPIGroup(ctx, OpenShiftSecurityAPIGroupVersion)
	if err != nil {
		return nil, fmt.Errorf("%w: checking %s: %v", ErrOpenShiftProbe, OpenShiftSecurityAPIGroupVersion, err)
	}
	hasConfig, err := d.Probe.HasAPIGroup(ctx, OpenShiftConfigAPIGroupVersion)
	if err != nil {
		return nil, fmt.Errorf("%w: checking %s: %v", ErrOpenShiftProbe, OpenShiftConfigAPIGroupVersion, err)
	}

	if !hasSecurity && !hasConfig {
		return nonOpenShiftProfile(), nil
	}
	if hasSecurity != hasConfig {
		return nil, fmt.Errorf("%w: security API=%t config API=%t", ErrIncompleteOpenShiftAPI, hasSecurity, hasConfig)
	}

	rawVersion, err := d.Probe.ClusterVersion(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: reading ClusterVersion: %v", ErrOpenShiftProbe, err)
	}
	parsed, err := parseOpenShiftClusterVersion(rawVersion)
	if err != nil {
		return nil, err
	}

	tier := classifyOpenShiftVersion(parsed)
	assignments := recommendedSCCAssignments()
	profile := &OpenShiftProfile{
		Detected:                true,
		IsOpenShift:             true,
		Version:                 parsed.String(),
		Major:                   parsed.Major(),
		Minor:                   parsed.Minor(),
		Patch:                   parsed.Patch(),
		SupportTier:             tier,
		SecurityAPIGroupPresent: hasSecurity,
		ConfigAPIGroupPresent:   hasConfig,
		SCCAssignments:          assignments,
		COSIControllerSCC:       assignments.COSIController,
		CSIControllerSCC:        assignments.CSIController,
		CSINodeSCC:              assignments.CSINode,
		RecommendedSCCs: map[string]string{
			"cosi-controller": assignments.COSIController,
			"csi-controller":  assignments.CSIController,
			"csi-node":        assignments.CSINode,
		},
	}
	return profile, nil
}

// NamespaceSCCRanges fetches and parses the OpenShift SCC annotations for ns.
func (d *OpenShiftDetector) NamespaceSCCRanges(ctx context.Context, ns string) (*NamespaceSCCRanges, error) {
	if d == nil || d.Probe == nil {
		return nil, fmt.Errorf("%w: discovery probe is nil", ErrOpenShiftProbe)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(ns) == "" {
		return nil, fmt.Errorf("%w: namespace is empty", ErrInvalidSCCRange)
	}
	annotations, err := d.Probe.NamespaceAnnotations(ctx, ns)
	if err != nil {
		return nil, fmt.Errorf("%w: reading namespace %q annotations: %v", ErrOpenShiftProbe, ns, err)
	}
	return ParseNamespaceSCCRanges(annotations)
}

func parseOpenShiftClusterVersion(raw string) (*semver.Version, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("%w: empty ClusterVersion", ErrInvalidOpenShiftVersion)
	}
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	// Tolerate wildcard patch notation such as "4.22.x".
	if strings.HasSuffix(s, ".x") || strings.HasSuffix(s, ".X") {
		s = s[:len(s)-1] + "0"
	}
	if !strings.Contains(s, ".") {
		return nil, fmt.Errorf("%w %q: expected major.minor[.patch]", ErrInvalidOpenShiftVersion, raw)
	}
	v, err := semver.NewVersion(s)
	if err != nil {
		return nil, fmt.Errorf("%w %q: %v", ErrInvalidOpenShiftVersion, raw, err)
	}
	if v.Major() == 0 {
		return nil, fmt.Errorf("%w %q: major version must be non-zero", ErrInvalidOpenShiftVersion, raw)
	}
	return v, nil
}

// classifyOpenShiftVersion maps a parsed ClusterVersion onto the published
// support matrix. Pre-release builds and versions outside the explicit
// 4.22.x and 5.0.x lines are classified as unsupported rather than silently
// inheriting the nearest release's SCC compatibility claims.
func classifyOpenShiftVersion(v *semver.Version) SupportTier {
	if v == nil {
		return SupportTierUnsupported
	}
	if v.Prerelease() != "" {
		return SupportTierUnsupported
	}
	major, minor := v.Major(), v.Minor()
	switch {
	case major == 5 && minor == 0:
		return SupportTierOpenShift50
	case major == 4 && minor == 22:
		return SupportTierOpenShift422
	case major == 4 && minor < 22:
		return SupportTierLegacy4
	default:
		return SupportTierUnsupported
	}
}

// SCCIDRange is an inclusive OpenShift allocated ID range [Start, End].
// Length is stored in addition to the endpoints to match OpenShift's
// "<start>/<length>" annotation representation.
type SCCIDRange struct {
	Start  uint32
	Length uint32
}

// End returns the inclusive upper bound. It returns 0 for an empty range and
// saturates at math.MaxUint32 if the range overflows.
func (r SCCIDRange) End() uint32 {
	if r.Length == 0 {
		return 0
	}
	end := uint64(r.Start) + uint64(r.Length) - 1
	if end > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(end)
}

// Contains reports whether id is within the inclusive range.
func (r SCCIDRange) Contains(id uint32) bool {
	if r.Length == 0 {
		return false
	}
	if id < r.Start {
		return false
	}
	return uint64(id)-uint64(r.Start) < uint64(r.Length)
}

// NamespaceSCCRanges holds the parsed OpenShift namespace SCC annotations.
type NamespaceSCCRanges struct {
	UIDRange           SCCIDRange
	SupplementalGroups []SCCIDRange
	MCS                string
	MCSSensitivity     string
	MCSCategories      []uint32
}

// ContainsUID reports whether uid is within the namespace UID allocation.
func (r *NamespaceSCCRanges) ContainsUID(uid uint32) bool {
	if r == nil || uid == 0 {
		return false
	}
	return r.UIDRange.Contains(uid)
}

// ContainsGID reports whether gid is within any namespace supplemental group
// allocation.
func (r *NamespaceSCCRanges) ContainsGID(gid uint32) bool {
	if r == nil || gid == 0 {
		return false
	}
	for _, g := range r.SupplementalGroups {
		if g.Contains(gid) {
			return true
		}
	}
	return false
}

// ParseNamespaceSCCRanges strictly parses the uid-range, supplemental-groups
// and mcs annotations OpenShift places on namespaces.
func ParseNamespaceSCCRanges(annotations map[string]string) (*NamespaceSCCRanges, error) {
	if annotations == nil {
		return nil, fmt.Errorf("%w: annotations are nil", ErrInvalidSCCRange)
	}

	uidRaw, ok := annotations[AnnotationSCCUIDRange]
	if !ok || strings.TrimSpace(uidRaw) == "" {
		return nil, fmt.Errorf("%w: missing %s", ErrInvalidSCCRange, AnnotationSCCUIDRange)
	}
	if uidRaw != strings.TrimSpace(uidRaw) {
		return nil, fmt.Errorf("%w: %s contains surrounding whitespace", ErrInvalidSCCRange, AnnotationSCCUIDRange)
	}
	uidRange, err := parseSCCIDRange(uidRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidSCCRange, AnnotationSCCUIDRange, err)
	}

	gidRaw, ok := annotations[AnnotationSCCSupplementalGroups]
	var gidRanges []SCCIDRange
	if !ok {
		// OpenShift omits the supplemental-groups annotation when a namespace
		// has no separate allocation; its SCC admission controller falls back
		// to the UID allocation for supplemental groups.
		gidRanges = []SCCIDRange{uidRange}
	} else {
		if strings.TrimSpace(gidRaw) == "" {
			return nil, fmt.Errorf("%w: missing %s", ErrInvalidSCCRange, AnnotationSCCSupplementalGroups)
		}
		if gidRaw != strings.TrimSpace(gidRaw) {
			return nil, fmt.Errorf("%w: %s contains surrounding whitespace", ErrInvalidSCCRange, AnnotationSCCSupplementalGroups)
		}
		parts := strings.Split(gidRaw, ",")
		gidRanges = make([]SCCIDRange, 0, len(parts))
		for _, part := range parts {
			if part == "" {
				return nil, fmt.Errorf("%w: %s contains an empty range", ErrInvalidSCCRange, AnnotationSCCSupplementalGroups)
			}
			if part != strings.TrimSpace(part) {
				return nil, fmt.Errorf("%w: %s contains whitespace", ErrInvalidSCCRange, AnnotationSCCSupplementalGroups)
			}
			g, err := parseSCCIDRange(part)
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %v", ErrInvalidSCCRange, AnnotationSCCSupplementalGroups, err)
			}
			gidRanges = append(gidRanges, g)
		}
	}

	mcsRaw, ok := annotations[AnnotationSCCMCS]
	if !ok || strings.TrimSpace(mcsRaw) == "" {
		return nil, fmt.Errorf("%w: missing %s", ErrInvalidMCSRange, AnnotationSCCMCS)
	}
	if mcsRaw != strings.TrimSpace(mcsRaw) {
		return nil, fmt.Errorf("%w: %s contains surrounding whitespace", ErrInvalidMCSRange, AnnotationSCCMCS)
	}
	sensitivity, categories, err := parseMCS(mcsRaw)
	if err != nil {
		return nil, err
	}

	return &NamespaceSCCRanges{
		UIDRange:           uidRange,
		SupplementalGroups: gidRanges,
		MCS:                mcsRaw,
		MCSSensitivity:     sensitivity,
		MCSCategories:      categories,
	}, nil
}

func parseSCCIDRange(raw string) (SCCIDRange, error) {
	if raw == "" {
		return SCCIDRange{}, fmt.Errorf("range is empty")
	}
	slashCount := strings.Count(raw, "/")
	dashCount := strings.Count(raw, "-")
	if slashCount > 0 {
		if slashCount != 1 || dashCount != 0 {
			return SCCIDRange{}, fmt.Errorf("range %q must be <start>/<length> or <start>-<end>", raw)
		}
		parts := strings.SplitN(raw, "/", 2)
		start, err := parseCanonicalUint32(parts[0])
		if err != nil {
			return SCCIDRange{}, fmt.Errorf("invalid start in %q: %v", raw, err)
		}
		length, err := parseCanonicalUint32(parts[1])
		if err != nil {
			return SCCIDRange{}, fmt.Errorf("invalid length in %q: %v", raw, err)
		}
		if start == 0 {
			return SCCIDRange{}, fmt.Errorf("range %q starts at root (0), which is not allowed", raw)
		}
		if length == 0 {
			return SCCIDRange{}, fmt.Errorf("range %q has zero length", raw)
		}
		end := uint64(start) + uint64(length) - 1
		if end > math.MaxUint32 {
			return SCCIDRange{}, fmt.Errorf("range %q overflows uint32", raw)
		}
		return SCCIDRange{Start: start, Length: length}, nil
	}
	if dashCount > 0 {
		if dashCount != 1 {
			return SCCIDRange{}, fmt.Errorf("range %q must be <start>/<length> or <start>-<end>", raw)
		}
		parts := strings.SplitN(raw, "-", 2)
		start, err := parseCanonicalUint32(parts[0])
		if err != nil {
			return SCCIDRange{}, fmt.Errorf("invalid start in %q: %v", raw, err)
		}
		end, err := parseCanonicalUint32(parts[1])
		if err != nil {
			return SCCIDRange{}, fmt.Errorf("invalid end in %q: %v", raw, err)
		}
		if start == 0 {
			return SCCIDRange{}, fmt.Errorf("range %q starts at root (0), which is not allowed", raw)
		}
		if end < start {
			return SCCIDRange{}, fmt.Errorf("range %q has an end before its start", raw)
		}
		// Compute the inclusive length in a widened integer so the maximum
		// valid range (1-MaxUint32) does not wrap.
		length := uint64(end) - uint64(start) + 1
		if length == 0 || length > math.MaxUint32 {
			return SCCIDRange{}, fmt.Errorf("range %q overflows uint32", raw)
		}
		return SCCIDRange{Start: start, Length: uint32(length)}, nil
	}
	return SCCIDRange{}, fmt.Errorf("range %q must be <start>/<length> or <start>-<end>", raw)
}

func parseCanonicalUint32(raw string) (uint32, error) {
	if raw == "" {
		return 0, fmt.Errorf("empty number")
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, fmt.Errorf("non-canonical leading zero in %q", raw)
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("non-decimal character in %q", raw)
		}
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("number %q out of uint32 range", raw)
	}
	return uint32(v), nil
}

func parseMCS(raw string) (string, []uint32, error) {
	if raw == "" {
		return "", nil, fmt.Errorf("%w: empty MCS label", ErrInvalidMCSRange)
	}
	if raw != strings.TrimSpace(raw) {
		return "", nil, fmt.Errorf("%w: MCS label contains surrounding whitespace", ErrInvalidMCSRange)
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 2 {
		return "", nil, fmt.Errorf("%w: MCS label %q must be s<number>:c<number>,...", ErrInvalidMCSRange, raw)
	}
	sensRaw, catsRaw := parts[0], parts[1]
	sensitivity, err := parseSensitivityLabel(sensRaw)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidMCSRange, err)
	}
	if catsRaw == "" {
		return "", nil, fmt.Errorf("%w: missing MCS categories", ErrInvalidMCSRange)
	}
	catParts := strings.Split(catsRaw, ",")
	categories := make([]uint32, 0, len(catParts))
	seen := make(map[uint32]struct{}, len(catParts))
	for _, cp := range catParts {
		if cp == "" {
			return "", nil, fmt.Errorf("%w: empty MCS category", ErrInvalidMCSRange)
		}
		if len(cp) < 2 || cp[0] != 'c' {
			return "", nil, fmt.Errorf("%w: malformed MCS category %q", ErrInvalidMCSRange, cp)
		}
		numRaw := cp[1:]
		for _, r := range numRaw {
			if r < '0' || r > '9' {
				return "", nil, fmt.Errorf("%w: malformed MCS category %q", ErrInvalidMCSRange, cp)
			}
		}
		n, err := parseCanonicalUint32(numRaw)
		if err != nil {
			return "", nil, fmt.Errorf("%w: MCS category %q: %v", ErrInvalidMCSRange, cp, err)
		}
		if n > 1023 {
			return "", nil, fmt.Errorf("%w: MCS category %q exceeds 1023", ErrInvalidMCSRange, cp)
		}
		if _, dup := seen[n]; dup {
			return "", nil, fmt.Errorf("%w: duplicate MCS category %q", ErrInvalidMCSRange, cp)
		}
		seen[n] = struct{}{}
		categories = append(categories, n)
	}
	return sensitivity, categories, nil
}

func parseSensitivityLabel(raw string) (string, error) {
	if len(raw) < 2 || raw[0] != 's' {
		return "", fmt.Errorf("malformed sensitivity label %q", raw)
	}
	numRaw := raw[1:]
	for _, r := range numRaw {
		if r < '0' || r > '9' {
			return "", fmt.Errorf("malformed sensitivity label %q", raw)
		}
	}
	n, err := parseCanonicalUint32(numRaw)
	if err != nil {
		return "", fmt.Errorf("sensitivity label %q: %v", raw, err)
	}
	if n > 255 {
		return "", fmt.Errorf("sensitivity label %q exceeds 255", raw)
	}
	return raw, nil
}

// SELinuxOptionKind is a mount(8) SELinux context option name.
type SELinuxOptionKind string

const (
	SELinuxOptionContext     SELinuxOptionKind = "context"
	SELinuxOptionFSContext   SELinuxOptionKind = "fscontext"
	SELinuxOptionDefContext  SELinuxOptionKind = "defcontext"
	SELinuxOptionRootContext SELinuxOptionKind = "rootcontext"
)

// SELinuxContext is a validated user:role:type:level SELinux label.
type SELinuxContext struct {
	User        string
	Role        string
	Type        string
	Level       string
	Sensitivity string
	Categories  []uint32
}

// String returns the canonical colon-separated SELinux context.
func (c *SELinuxContext) String() string {
	if c == nil {
		return ""
	}
	return strings.Join([]string{c.User, c.Role, c.Type, c.Level}, ":")
}

// ParseSELinuxContext strictly validates an SELinux context label.
func ParseSELinuxContext(raw string) (*SELinuxContext, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty context", ErrInvalidSELinuxContext)
	}
	if len(raw) > 1024 {
		return nil, fmt.Errorf("%w: context is too long", ErrInvalidSELinuxContext)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == 0x7f {
			return nil, fmt.Errorf("%w: context contains whitespace or control characters", ErrInvalidSELinuxContext)
		}
	}
	if strings.ContainsAny(raw, "\"'`$;&|<>(){}[]*?!~\\/") {
		return nil, fmt.Errorf("%w: context contains a forbidden character", ErrInvalidSELinuxContext)
	}

	parts := strings.SplitN(raw, ":", 4)
	if len(parts) != 4 {
		return nil, fmt.Errorf("%w: context must be user:role:type:level", ErrInvalidSELinuxContext)
	}
	user, role, typ, level := parts[0], parts[1], parts[2], parts[3]
	for name, field := range map[string]string{"user": user, "role": role, "type": typ} {
		if err := validateSELinuxIdentifier(field); err != nil {
			return nil, fmt.Errorf("%w: invalid %s: %v", ErrInvalidSELinuxContext, name, err)
		}
	}
	sensitivity, categories, err := parseSELinuxLevel(level)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSELinuxContext, err)
	}
	return &SELinuxContext{
		User:        user,
		Role:        role,
		Type:        typ,
		Level:       level,
		Sensitivity: sensitivity,
		Categories:  categories,
	}, nil
}

func validateSELinuxIdentifier(s string) error {
	if s == "" {
		return fmt.Errorf("field is empty")
	}
	if strings.Contains(s, "..") {
		return fmt.Errorf("field %q contains path traversal", s)
	}
	for i, r := range s {
		if i == 0 {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_') {
				return fmt.Errorf("field %q must start with a letter or underscore", s)
			}
			continue
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-') {
			return fmt.Errorf("field %q contains an invalid character", s)
		}
	}
	return nil
}

func parseSELinuxLevel(level string) (string, []uint32, error) {
	if level == "" {
		return "", nil, fmt.Errorf("level is empty")
	}
	parts := strings.Split(level, ":")
	if len(parts) > 2 {
		return "", nil, fmt.Errorf("level %q has too many ':' separators", level)
	}
	sensPart := parts[0]
	if sensPart == "" {
		return "", nil, fmt.Errorf("missing sensitivity label")
	}
	sensPieces := strings.Split(sensPart, "-")
	if len(sensPieces) > 2 {
		return "", nil, fmt.Errorf("malformed sensitivity range %q", sensPart)
	}
	low, err := parseSELinuxSensitivity(sensPieces[0])
	if err != nil {
		return "", nil, err
	}
	high := low
	if len(sensPieces) == 2 {
		if sensPieces[1] == "" {
			return "", nil, fmt.Errorf("malformed sensitivity range %q", sensPart)
		}
		high, err = parseSELinuxSensitivity(sensPieces[1])
		if err != nil {
			return "", nil, err
		}
		if high < low {
			return "", nil, fmt.Errorf("sensitivity range %q is reversed", sensPart)
		}
	}

	var categories []uint32
	if len(parts) == 2 {
		catsPart := parts[1]
		if catsPart == "" {
			return "", nil, fmt.Errorf("missing categories after ':'")
		}
		for _, item := range strings.Split(catsPart, ",") {
			if item == "" {
				return "", nil, fmt.Errorf("empty category label")
			}
			catLow, catHigh, err := parseSELinuxCategoryItem(item)
			if err != nil {
				return "", nil, err
			}
			categories = append(categories, catLow)
			if catHigh != catLow {
				categories = append(categories, catHigh)
			}
		}
	}
	return sensPart, categories, nil
}

func parseSELinuxSensitivity(raw string) (uint32, error) {
	if len(raw) < 2 || raw[0] != 's' {
		return 0, fmt.Errorf("malformed sensitivity label %q", raw)
	}
	numRaw := raw[1:]
	for _, r := range numRaw {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("malformed sensitivity label %q", raw)
		}
	}
	n, err := parseCanonicalUint32(numRaw)
	if err != nil {
		return 0, fmt.Errorf("sensitivity label %q: %v", raw, err)
	}
	if n > 255 {
		return 0, fmt.Errorf("sensitivity label %q exceeds 255", raw)
	}
	return n, nil
}

func parseSELinuxCategoryItem(raw string) (uint32, uint32, error) {
	// Accept a single category (c123) or a category range (c1.c3 or c1.c3).
	pieces := strings.Split(raw, ".")
	if len(pieces) > 2 {
		return 0, 0, fmt.Errorf("malformed category label %q", raw)
	}
	low, err := parseSELinuxCategory(pieces[0])
	if err != nil {
		return 0, 0, err
	}
	if len(pieces) == 1 {
		return low, low, nil
	}
	highRaw := pieces[1]
	if !strings.HasPrefix(highRaw, "c") {
		return 0, 0, fmt.Errorf("malformed category range %q", raw)
	}
	high, err := parseSELinuxCategory(highRaw)
	if err != nil {
		return 0, 0, err
	}
	if high < low {
		return 0, 0, fmt.Errorf("category range %q is reversed", raw)
	}
	return low, high, nil
}

func parseSELinuxCategory(raw string) (uint32, error) {
	if len(raw) < 2 || raw[0] != 'c' {
		return 0, fmt.Errorf("malformed category label %q", raw)
	}
	numRaw := raw[1:]
	for _, r := range numRaw {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("malformed category label %q", raw)
		}
	}
	n, err := parseCanonicalUint32(numRaw)
	if err != nil {
		return 0, fmt.Errorf("category label %q: %v", raw, err)
	}
	if n > 1023 {
		return 0, fmt.Errorf("category label %q exceeds 1023", raw)
	}
	return n, nil
}

func normalizeSELinuxOptionKind(kind SELinuxOptionKind) (SELinuxOptionKind, error) {
	if kind == "" {
		return SELinuxOptionContext, nil
	}
	switch kind {
	case SELinuxOptionContext, SELinuxOptionFSContext, SELinuxOptionDefContext, SELinuxOptionRootContext:
		return kind, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidSELinuxOptionKind, kind)
	}
}

// BuildSELinuxMountOption formats a validated SELinux context as a mount
// option. The format is `<kind>="<user:role:type:level>"`. Double quotes are
// used because the level contains commas (for example s0:c1,c2), matching the
// quoting convention used by mount.nfs and mount.cifs. The context is strictly
// validated before formatting, so no quotes or metacharacters can escape.
func BuildSELinuxMountOption(kind SELinuxOptionKind, ctx *SELinuxContext) (string, error) {
	k, err := normalizeSELinuxOptionKind(kind)
	if err != nil {
		return "", err
	}
	if ctx == nil {
		return "", ErrSELinuxContextRequired
	}
	canonical, err := ParseSELinuxContext(ctx.String())
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`%s="%s"`, k, canonical.String()), nil
}

// ParseMountOptions splits one or more comma-separated mount option strings
// with a quote-aware parser. Commas inside double quotes (for example an
// SELinux MCS label such as s0:c123,c456) stay in the same option token.
func ParseMountOptions(options ...string) ([]string, error) {
	var out []string
	for _, raw := range options {
		tokens, err := splitMountOptionTokens(raw)
		if err != nil {
			return nil, err
		}
		for _, token := range tokens {
			if token != "" {
				out = append(out, token)
			}
		}
	}
	return out, nil
}

// MergeSELinuxMountOption appends the validated SELinux mount option to
// existing, or returns existing unchanged when an identical option is already
// present. A duplicate SELinux option of the same kind with a different context
// is rejected with ErrConflictingSELinuxOption, including conflicting values
// already present in the existing option list. The input slice is not modified.
func MergeSELinuxMountOption(existing []string, kind SELinuxOptionKind, rawContext string) ([]string, error) {
	k, err := normalizeSELinuxOptionKind(kind)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseSELinuxContext(rawContext)
	if err != nil {
		return nil, err
	}
	want := parsed.String()

	out := make([]string, 0, len(existing)+1)
	out = append(out, existing...)

	foundSameKind := false
	existingByKind := map[SELinuxOptionKind]string{}
	for _, entry := range existing {
		tokens, err := splitMountOptionTokens(entry)
		if err != nil {
			return nil, err
		}
		for _, token := range tokens {
			if token == "" {
				continue
			}
			key, value, hasValue := strings.Cut(token, "=")
			if !hasValue || !isSELinuxMountOptionKey(key) {
				continue
			}
			rawValue, err := unquoteSELinuxOptionValue(value)
			if err != nil {
				return nil, fmt.Errorf("%w: existing %s option: %v", ErrInvalidSELinuxContext, key, err)
			}
			existingCtx, err := ParseSELinuxContext(rawValue)
			if err != nil {
				return nil, fmt.Errorf("%w: existing %s option: %v", ErrInvalidSELinuxContext, key, err)
			}
			existingCanonical := existingCtx.String()
			existingKind := SELinuxOptionKind(key)
			if previous, ok := existingByKind[existingKind]; ok && previous != existingCanonical {
				return nil, fmt.Errorf("%w: %s has conflicting values %q and %q", ErrConflictingSELinuxOption, key, previous, existingCanonical)
			}
			existingByKind[existingKind] = existingCanonical
			if existingKind == k {
				if existingCanonical != want {
					return nil, fmt.Errorf("%w: %s already set to %q, refusing %q", ErrConflictingSELinuxOption, key, existingCanonical, want)
				}
				foundSameKind = true
				continue
			}
			if existingCanonical != want {
				return nil, fmt.Errorf("%w: existing %s option %q conflicts with requested %s %q", ErrConflictingSELinuxOption, key, existingCanonical, k, want)
			}
		}
	}
	if foundSameKind {
		return out, nil
	}

	built := fmt.Sprintf(`%s="%s"`, k, want)
	out = append(out, built)
	return out, nil
}

// NodeSELinuxConfig is administrator-controlled SELinux policy applied by the
// CSI node process. It is deliberately separate from CSI mount-request flags
// so a StorageClass or PV cannot inject SELinux labels.
type NodeSELinuxConfig struct {
	Kind    SELinuxOptionKind
	Context string
}

// MergeNodeSELinuxMountOptions builds the final mount option list from the
// driver's base options, untrusted CSI mount flags, and administrator node
// configuration. SELinux options are accepted only from NodeSELinuxConfig;
// any SELinux option supplied through CSI mount flags is rejected.
func MergeNodeSELinuxMountOptions(base, csiMountFlags []string, cfg *NodeSELinuxConfig) ([]string, error) {
	baseTokens, err := ParseMountOptions(base...)
	if err != nil {
		return nil, err
	}
	csiTokens, err := ParseMountOptions(csiMountFlags...)
	if err != nil {
		return nil, err
	}
	for _, token := range csiTokens {
		key, _, hasValue := strings.Cut(token, "=")
		if hasValue && isSELinuxMountOptionKey(key) {
			return nil, fmt.Errorf("%w: SELinux option %q must come from node configuration", ErrConflictingSELinuxOption, key)
		}
	}
	combined := make([]string, 0, len(baseTokens)+len(csiTokens))
	seen := make(map[string]struct{}, len(baseTokens)+len(csiTokens))
	for _, token := range append(append([]string(nil), baseTokens...), csiTokens...) {
		if _, ok := seen[token]; ok {
			continue
		}
		seen[token] = struct{}{}
		combined = append(combined, token)
	}
	if cfg == nil || cfg.Context == "" {
		return combined, nil
	}
	return MergeSELinuxMountOption(combined, cfg.Kind, cfg.Context)
}

// NamespaceControllerIdentity returns the namespace-assigned UID and primary
// supplemental GID an OpenShift controller should use instead of a fixed
// image UID such as 65532.
func NamespaceControllerIdentity(ranges *NamespaceSCCRanges) (uint32, uint32, error) {
	if ranges == nil {
		return 0, 0, fmt.Errorf("%w: namespace SCC ranges are nil", ErrNamespaceIDNotAllocated)
	}
	uid := ranges.UIDRange.Start
	if uid == 0 || !ranges.ContainsUID(uid) {
		return 0, 0, fmt.Errorf("%w: UID allocation is empty", ErrNamespaceIDNotAllocated)
	}
	if len(ranges.SupplementalGroups) == 0 {
		return 0, 0, fmt.Errorf("%w: supplemental group allocation is empty", ErrNamespaceIDNotAllocated)
	}
	gid := ranges.SupplementalGroups[0].Start
	if gid == 0 || !ranges.ContainsGID(gid) {
		return 0, 0, fmt.Errorf("%w: supplemental GID allocation is empty", ErrNamespaceIDNotAllocated)
	}
	return uid, gid, nil
}

// ValidateNamespaceControllerIdentity rejects fixed container identities that
// fall outside the namespace's OpenShift UID and supplemental group ranges.
func ValidateNamespaceControllerIdentity(ranges *NamespaceSCCRanges, uid, gid uint32) error {
	if ranges == nil {
		return fmt.Errorf("%w: namespace SCC ranges are nil", ErrNamespaceIDNotAllocated)
	}
	if uid == 0 || !ranges.ContainsUID(uid) {
		return fmt.Errorf("%w: UID %d is outside the namespace allocation", ErrNamespaceIDNotAllocated, uid)
	}
	if gid == 0 || !ranges.ContainsGID(gid) {
		return fmt.Errorf("%w: GID %d is outside the namespace allocation", ErrNamespaceIDNotAllocated, gid)
	}
	return nil
}

// ValidateNodeHostPath enforces the kubelet hostPath allowlist for the CSI node
// workload. It compensates for the OpenShift SCC API having no per-path
// allowedHostPaths field. The shipped node DaemonSet mounts /var/lib/kubelet
// with bidirectional propagation plus the plugin and plugin-registry paths.
func ValidateNodeHostPath(hostPath string) error {
	if hostPath == "" || strings.ContainsAny(hostPath, "\x00\r\n") || !strings.HasPrefix(hostPath, "/") {
		return fmt.Errorf("%w: %q must be an absolute path without control characters", ErrHostPathNotAllowed, hostPath)
	}
	cleaned := path.Clean(hostPath)
	if cleaned != hostPath {
		return fmt.Errorf("%w: %q must be a clean path", ErrHostPathNotAllowed, hostPath)
	}
	if hostPath == "/var/lib/kubelet" {
		return nil
	}
	for _, allowed := range []string{
		"/var/lib/kubelet/plugins",
		"/var/lib/kubelet/plugins_registry",
		"/var/lib/kubelet/pods",
	} {
		if hostPath == allowed || strings.HasPrefix(hostPath, allowed+"/") {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrHostPathNotAllowed, hostPath)
}

// ValidateNodeHostPaths validates every hostPath volume in a node pod.
func ValidateNodeHostPaths(hostPaths []string) error {
	for _, hostPath := range hostPaths {
		if err := ValidateNodeHostPath(hostPath); err != nil {
			return err
		}
	}
	return nil
}

func isSELinuxMountOptionKey(key string) bool {
	switch SELinuxOptionKind(key) {
	case SELinuxOptionContext, SELinuxOptionFSContext, SELinuxOptionDefContext, SELinuxOptionRootContext:
		return true
	default:
		return false
	}
}

// splitMountOptionTokens splits a comma-separated mount option string while
// respecting double-quoted values (SELinux levels contain commas).
func splitMountOptionTokens(s string) ([]string, error) {
	var tokens []string
	var b strings.Builder
	inQuote := false
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			return nil, fmt.Errorf("%w: escape sequences are not permitted in mount options", ErrInvalidSELinuxContext)
		case r == '\\':
			escaped = true
			return nil, fmt.Errorf("%w: escape sequences are not permitted in mount options", ErrInvalidSELinuxContext)
		case r == '"':
			inQuote = !inQuote
			b.WriteRune(r)
		case r == ',' && !inQuote:
			tokens = append(tokens, strings.TrimSpace(b.String()))
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	if inQuote {
		return nil, fmt.Errorf("%w: unterminated quote in mount option", ErrInvalidSELinuxContext)
	}
	tokens = append(tokens, strings.TrimSpace(b.String()))
	return tokens, nil
}

func unquoteSELinuxOptionValue(value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("option value is empty")
	}
	if strings.HasPrefix(value, `"`) || strings.HasSuffix(value, `"`) {
		if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
			return "", fmt.Errorf("mismatched quotes in option value")
		}
		inner := value[1 : len(value)-1]
		if strings.Contains(inner, `"`) {
			return "", fmt.Errorf("nested quotes in option value")
		}
		return inner, nil
	}
	return value, nil
}

// OpenShiftReconciliation is the validated OpenShift posture resolved for one
// namespace and an optional administrator-controlled node SELinux policy.
type OpenShiftReconciliation struct {
	Profile           *OpenShiftProfile
	Ranges            *NamespaceSCCRanges
	ControllerUID     uint32
	ControllerGID     uint32
	NodeSELinuxOption string
}

// ReconcileOpenShift wires discovery, namespace SCC range validation, and
// administrator SELinux node policy into one deterministic result. A
// non-OpenShift cluster returns only the detected profile; an OpenShift
// cluster requires valid namespace SCC annotations for controller identity.
func ReconcileOpenShift(ctx context.Context, detector *OpenShiftDetector, namespace string, nodeSELinux *NodeSELinuxConfig) (*OpenShiftReconciliation, error) {
	if detector == nil {
		return nil, fmt.Errorf("%w: detector is nil", ErrOpenShiftProbe)
	}
	profile, err := detector.Detect(ctx)
	if err != nil {
		return nil, err
	}
	result := &OpenShiftReconciliation{Profile: profile}
	if !profile.IsOpenShift {
		return result, nil
	}
	if strings.TrimSpace(namespace) == "" {
		return nil, fmt.Errorf("%w: namespace is required on OpenShift", ErrInvalidSCCRange)
	}
	ranges, err := detector.NamespaceSCCRanges(ctx, namespace)
	if err != nil {
		return nil, err
	}
	uid, gid, err := NamespaceControllerIdentity(ranges)
	if err != nil {
		return nil, err
	}
	result.Ranges = ranges
	result.ControllerUID = uid
	result.ControllerGID = gid
	if nodeSELinux != nil && nodeSELinux.Context != "" {
		options, err := MergeNodeSELinuxMountOptions(nil, nil, nodeSELinux)
		if err != nil {
			return nil, err
		}
		if len(options) != 1 {
			return nil, fmt.Errorf("%w: expected one SELinux mount option", ErrInvalidSELinuxContext)
		}
		result.NodeSELinuxOption = options[0]
	}
	return result, nil
}
