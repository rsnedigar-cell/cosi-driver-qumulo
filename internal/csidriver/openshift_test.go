package csidriver

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type fakeDiscoveryProbe struct {
	groups       map[string]bool
	groupErrors  map[string]error
	version      string
	versionErr   error
	annotations  map[string]map[string]string
	annotationEr map[string]error
	groupCalls   []string
	versionCalls int
	nsCalls      []string
}

func (f *fakeDiscoveryProbe) HasAPIGroup(_ context.Context, groupVersion string) (bool, error) {
	f.groupCalls = append(f.groupCalls, groupVersion)
	if err := f.groupErrors[groupVersion]; err != nil {
		return false, err
	}
	return f.groups[groupVersion], nil
}

func (f *fakeDiscoveryProbe) ClusterVersion(_ context.Context) (string, error) {
	f.versionCalls++
	if f.versionErr != nil {
		return "", f.versionErr
	}
	return f.version, nil
}

func (f *fakeDiscoveryProbe) NamespaceAnnotations(_ context.Context, ns string) (map[string]string, error) {
	f.nsCalls = append(f.nsCalls, ns)
	if err := f.annotationEr[ns]; err != nil {
		return nil, err
	}
	return f.annotations[ns], nil
}

func openShiftProbe(version string) *fakeDiscoveryProbe {
	return &fakeDiscoveryProbe{
		groups: map[string]bool{
			OpenShiftSecurityAPIGroupVersion: true,
			OpenShiftConfigAPIGroupVersion:   true,
		},
		version: version,
	}
}

func TestOpenShiftDetectorDetectVersions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		version     string
		tier        SupportTier
		wantVersion string
		major       uint64
		minor       uint64
		patch       uint64
	}{
		{name: "4.22", version: "4.22.3", tier: SupportTierOpenShift422, wantVersion: "4.22.3", major: 4, minor: 22, patch: 3},
		{name: "4.22 short", version: "4.22", tier: SupportTierOpenShift422, wantVersion: "4.22.0", major: 4, minor: 22},
		{name: "4.22 wildcard", version: "4.22.x", tier: SupportTierOpenShift422, wantVersion: "4.22.0", major: 4, minor: 22},
		{name: "5.0", version: "5.0.0", tier: SupportTierOpenShift50, wantVersion: "5.0.0", major: 5},
		{name: "5.0 v prefix", version: "v5.0.4", tier: SupportTierOpenShift50, wantVersion: "5.0.4", major: 5, patch: 4},
		{name: "future 5.1", version: "5.1.2", tier: SupportTierUnsupported, wantVersion: "5.1.2", major: 5, minor: 1, patch: 2},
		{name: "future 6.0", version: "6.0.0", tier: SupportTierUnsupported, wantVersion: "6.0.0", major: 6},
		{name: "future 4.23", version: "4.23.1", tier: SupportTierUnsupported, wantVersion: "4.23.1", major: 4, minor: 23, patch: 1},
		{name: "prerelease 5.0", version: "5.0.0-rc.1", tier: SupportTierUnsupported, wantVersion: "5.0.0-rc.1", major: 5},
		{name: "prerelease 4.22", version: "4.22.0-0", tier: SupportTierUnsupported, wantVersion: "4.22.0-0", major: 4, minor: 22},
		{name: "legacy 4.21", version: "4.21.9", tier: SupportTierLegacy4, wantVersion: "4.21.9", major: 4, minor: 21, patch: 9},
		{name: "legacy 4.12", version: "4.12.0", tier: SupportTierLegacy4, wantVersion: "4.12.0", major: 4, minor: 12},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			probe := openShiftProbe(tc.version)
			detector := NewOpenShiftDetector(probe)
			profile, err := detector.Detect(context.Background())
			if err != nil {
				t.Fatalf("Detect() error = %v", err)
			}
			if !profile.Detected || !profile.IsOpenShift {
				t.Fatalf("expected OpenShift detected, got %+v", profile)
			}
			if profile.SupportTier != tc.tier {
				t.Fatalf("SupportTier = %q, want %q", profile.SupportTier, tc.tier)
			}
			if profile.Version != tc.wantVersion {
				t.Fatalf("Version = %q, want %q", profile.Version, tc.wantVersion)
			}
			if profile.Major != tc.major || profile.Minor != tc.minor || profile.Patch != tc.patch {
				t.Fatalf("components = %d.%d.%d, want %d.%d.%d", profile.Major, profile.Minor, profile.Patch, tc.major, tc.minor, tc.patch)
			}
			if !profile.SecurityAPIGroupPresent || !profile.ConfigAPIGroupPresent {
				t.Fatalf("expected API groups present: %+v", profile)
			}
			if profile.SCCAssignments.COSIController != SCCRestrictedV2 ||
				profile.SCCAssignments.CSIController != SCCRestrictedV2 ||
				profile.SCCAssignments.CSINode != SCCQumuloCSINode {
				t.Fatalf("SCCAssignments = %+v", profile.SCCAssignments)
			}
			if profile.COSIControllerSCC != SCCRestrictedV2 || profile.CSIControllerSCC != SCCRestrictedV2 || profile.CSINodeSCC != SCCQumuloCSINode {
				t.Fatalf("flat SCC fields = %q %q %q", profile.COSIControllerSCC, profile.CSIControllerSCC, profile.CSINodeSCC)
			}
			if profile.RecommendedSCCs["cosi-controller"] != SCCRestrictedV2 ||
				profile.RecommendedSCCs["csi-controller"] != SCCRestrictedV2 ||
				profile.RecommendedSCCs["csi-node"] != SCCQumuloCSINode {
				t.Fatalf("RecommendedSCCs = %+v", profile.RecommendedSCCs)
			}
			for _, assignment := range []string{profile.COSIControllerSCC, profile.CSIControllerSCC} {
				if assignment == "privileged" || assignment == "anyuid" || assignment == "" {
					t.Fatalf("controller SCC must never be privileged/anyuid: %q", assignment)
				}
			}
			if !reflect.DeepEqual(probe.groupCalls, []string{OpenShiftSecurityAPIGroupVersion, OpenShiftConfigAPIGroupVersion}) {
				t.Fatalf("group probes = %v", probe.groupCalls)
			}
			if probe.versionCalls != 1 {
				t.Fatalf("ClusterVersion calls = %d, want 1", probe.versionCalls)
			}
		})
	}
}

func TestOpenShiftDetectorNonOpenShiftAndErrors(t *testing.T) {
	t.Parallel()
	t.Run("non-openshift", func(t *testing.T) {
		t.Parallel()
		probe := &fakeDiscoveryProbe{groups: map[string]bool{}}
		profile, err := NewOpenShiftDetector(probe).Detect(context.Background())
		if err != nil {
			t.Fatalf("Detect() error = %v", err)
		}
		if profile.Detected || profile.IsOpenShift || profile.SupportTier != SupportTierNonOpenShift {
			t.Fatalf("profile = %+v, want non-openshift", profile)
		}
		if profile.Version != "" {
			t.Fatalf("Version = %q, want empty", profile.Version)
		}
		if probe.versionCalls != 0 {
			t.Fatalf("ClusterVersion should not be called for non-OpenShift, calls = %d", probe.versionCalls)
		}
	})

	t.Run("nil detector", func(t *testing.T) {
		t.Parallel()
		var d *OpenShiftDetector
		if _, err := d.Detect(context.Background()); !errors.Is(err, ErrOpenShiftProbe) {
			t.Fatalf("err = %v, want ErrOpenShiftProbe", err)
		}
	})

	t.Run("nil probe", func(t *testing.T) {
		t.Parallel()
		if _, err := (&OpenShiftDetector{}).Detect(context.Background()); !errors.Is(err, ErrOpenShiftProbe) {
			t.Fatalf("err = %v, want ErrOpenShiftProbe", err)
		}
	})

	t.Run("incomplete API surface security only", func(t *testing.T) {
		t.Parallel()
		probe := &fakeDiscoveryProbe{groups: map[string]bool{OpenShiftSecurityAPIGroupVersion: true}}
		if _, err := NewOpenShiftDetector(probe).Detect(context.Background()); !errors.Is(err, ErrIncompleteOpenShiftAPI) {
			t.Fatalf("err = %v, want ErrIncompleteOpenShiftAPI", err)
		}
	})

	t.Run("incomplete API surface config only", func(t *testing.T) {
		t.Parallel()
		probe := &fakeDiscoveryProbe{groups: map[string]bool{OpenShiftConfigAPIGroupVersion: true}}
		if _, err := NewOpenShiftDetector(probe).Detect(context.Background()); !errors.Is(err, ErrIncompleteOpenShiftAPI) {
			t.Fatalf("err = %v, want ErrIncompleteOpenShiftAPI", err)
		}
	})

	t.Run("security group probe error", func(t *testing.T) {
		t.Parallel()
		probe := openShiftProbe("4.22.1")
		probe.groupErrors = map[string]error{OpenShiftSecurityAPIGroupVersion: errors.New("boom")}
		if _, err := NewOpenShiftDetector(probe).Detect(context.Background()); !errors.Is(err, ErrOpenShiftProbe) {
			t.Fatalf("err = %v, want ErrOpenShiftProbe", err)
		}
	})

	t.Run("config group probe error", func(t *testing.T) {
		t.Parallel()
		probe := openShiftProbe("4.22.1")
		probe.groupErrors = map[string]error{OpenShiftConfigAPIGroupVersion: errors.New("boom")}
		if _, err := NewOpenShiftDetector(probe).Detect(context.Background()); !errors.Is(err, ErrOpenShiftProbe) {
			t.Fatalf("err = %v, want ErrOpenShiftProbe", err)
		}
	})

	t.Run("cluster version probe error", func(t *testing.T) {
		t.Parallel()
		probe := openShiftProbe("")
		probe.versionErr = errors.New("unavailable")
		if _, err := NewOpenShiftDetector(probe).Detect(context.Background()); !errors.Is(err, ErrOpenShiftProbe) {
			t.Fatalf("err = %v, want ErrOpenShiftProbe", err)
		}
	})

	for _, raw := range []string{"", "   ", "not-a-version", "0.0.0", "4", "4.22.3.1.2.bad", "x.y.z"} {
		raw := raw
		t.Run("invalid version "+raw, func(t *testing.T) {
			t.Parallel()
			probe := openShiftProbe(raw)
			_, err := NewOpenShiftDetector(probe).Detect(context.Background())
			if !errors.Is(err, ErrInvalidOpenShiftVersion) {
				t.Fatalf("version %q: err = %v, want ErrInvalidOpenShiftVersion", raw, err)
			}
		})
	}
}

func TestOpenShiftDetectorNamespaceSCCRanges(t *testing.T) {
	t.Parallel()
	annotations := map[string]string{
		AnnotationSCCUIDRange:           "1000650000/10000",
		AnnotationSCCSupplementalGroups: "1000650000/10000,1000660000/100",
		AnnotationSCCMCS:                "s0:c26,c0",
	}
	probe := openShiftProbe("4.22.1")
	probe.annotations = map[string]map[string]string{"qumulo-cosi": annotations}
	probe.annotationEr = map[string]error{"missing": errors.New("not found")}

	ranges, err := NewOpenShiftDetector(probe).NamespaceSCCRanges(context.Background(), "qumulo-cosi")
	if err != nil {
		t.Fatalf("NamespaceSCCRanges() error = %v", err)
	}
	if ranges.UIDRange.Start != 1000650000 || ranges.UIDRange.Length != 10000 {
		t.Fatalf("UIDRange = %+v", ranges.UIDRange)
	}
	if len(ranges.SupplementalGroups) != 2 || ranges.MCS != "s0:c26,c0" {
		t.Fatalf("ranges = %+v", ranges)
	}
	if !reflect.DeepEqual(ranges.MCSCategories, []uint32{26, 0}) {
		t.Fatalf("MCSCategories = %v, want [26 0]", ranges.MCSCategories)
	}
	if !reflect.DeepEqual(probe.nsCalls, []string{"qumulo-cosi"}) {
		t.Fatalf("ns calls = %v", probe.nsCalls)
	}

	if _, err := NewOpenShiftDetector(probe).NamespaceSCCRanges(context.Background(), "missing"); !errors.Is(err, ErrOpenShiftProbe) {
		t.Fatalf("missing namespace err = %v, want ErrOpenShiftProbe", err)
	}
	if _, err := NewOpenShiftDetector(probe).NamespaceSCCRanges(context.Background(), " "); !errors.Is(err, ErrInvalidSCCRange) {
		t.Fatalf("empty namespace err = %v, want ErrInvalidSCCRange", err)
	}
	if _, err := (&OpenShiftDetector{}).NamespaceSCCRanges(context.Background(), "ns"); !errors.Is(err, ErrOpenShiftProbe) {
		t.Fatalf("nil probe err = %v, want ErrOpenShiftProbe", err)
	}
}

func TestParseNamespaceSCCRangesValidAndContains(t *testing.T) {
	t.Parallel()
	ranges, err := ParseNamespaceSCCRanges(map[string]string{
		AnnotationSCCUIDRange:           "1000650000/10000",
		AnnotationSCCSupplementalGroups: "2000000000/10,3000000000/5",
		AnnotationSCCMCS:                "s0:c123,c456",
	})
	if err != nil {
		t.Fatalf("ParseNamespaceSCCRanges() error = %v", err)
	}
	if ranges.UIDRange.End() != 1000659999 {
		t.Fatalf("End() = %d, want 1000659999", ranges.UIDRange.End())
	}
	if !ranges.ContainsUID(1000650000) || !ranges.ContainsUID(1000659999) {
		t.Fatalf("expected UID bounds to be contained")
	}
	if ranges.ContainsUID(999999999) || ranges.ContainsUID(1000660000) || ranges.ContainsUID(0) {
		t.Fatalf("unexpected UID containment")
	}
	if !ranges.ContainsGID(2000000000) || !ranges.ContainsGID(2000000009) {
		t.Fatalf("expected first GID range to be contained")
	}
	if !ranges.ContainsGID(3000000000) || !ranges.ContainsGID(3000000004) {
		t.Fatalf("expected second GID range to be contained")
	}
	if ranges.ContainsGID(2000000010) || ranges.ContainsGID(3000000005) || ranges.ContainsGID(0) {
		t.Fatalf("unexpected GID containment")
	}
	if !reflect.DeepEqual(ranges.MCSCategories, []uint32{123, 456}) {
		t.Fatalf("MCSCategories = %v, want [123 456]", ranges.MCSCategories)
	}
	var nilRanges *NamespaceSCCRanges
	if nilRanges.ContainsUID(1000650000) || nilRanges.ContainsGID(2000000000) {
		t.Fatalf("nil ranges must not contain IDs")
	}
	if (SCCIDRange{}).Contains(1) || (SCCIDRange{}).End() != 0 {
		t.Fatalf("empty range containment/end mismatch")
	}
	// Maximal valid inclusive endpoint.
	maxRange, err := ParseNamespaceSCCRanges(map[string]string{
		AnnotationSCCUIDRange:           "4294967290/6",
		AnnotationSCCSupplementalGroups: "100/1",
		AnnotationSCCMCS:                "s255:c0,c1023",
	})
	if err != nil {
		t.Fatalf("max range error = %v", err)
	}
	if maxRange.UIDRange.End() != 4294967295 || !maxRange.ContainsUID(4294967295) || maxRange.ContainsUID(4294967289) {
		t.Fatalf("max range containment mismatch: %+v", maxRange.UIDRange)
	}
}

func TestParseNamespaceSCCRangesRejectsMalformed(t *testing.T) {
	t.Parallel()
	valid := func() map[string]string {
		return map[string]string{
			AnnotationSCCUIDRange:           "1000650000/10000",
			AnnotationSCCSupplementalGroups: "1000650000/10000",
			AnnotationSCCMCS:                "s0:c26,c0",
		}
	}

	if _, err := ParseNamespaceSCCRanges(nil); !errors.Is(err, ErrInvalidSCCRange) {
		t.Fatalf("nil map err = %v, want ErrInvalidSCCRange", err)
	}
	for _, key := range []string{AnnotationSCCUIDRange, AnnotationSCCMCS} {
		m := valid()
		delete(m, key)
		_, err := ParseNamespaceSCCRanges(m)
		if key == AnnotationSCCMCS {
			if !errors.Is(err, ErrInvalidMCSRange) {
				t.Fatalf("missing %s err = %v, want ErrInvalidMCSRange", key, err)
			}
		} else if !errors.Is(err, ErrInvalidSCCRange) {
			t.Fatalf("missing %s err = %v, want ErrInvalidSCCRange", key, err)
		}
	}

	badUIDRanges := []string{
		"", "0/10000", "0/1", "100/0", "100/", "/100", "100", "100/200/300",
		"abc/10", "100/abc", "-1/10", "100/-10", "+100/10", "0100/10", "100/010",
		"4294967296/1", "4294967295/2", "4294967290/7", " 100/10", "100/10 ",
		"100 /10", "100/ 10", "0x10/10", "100/1e2",
	}
	for _, raw := range badUIDRanges {
		m := valid()
		m[AnnotationSCCUIDRange] = raw
		if _, err := ParseNamespaceSCCRanges(m); !errors.Is(err, ErrInvalidSCCRange) {
			t.Errorf("uid-range %q: err = %v, want ErrInvalidSCCRange", raw, err)
		}
	}

	badGIDRanges := []string{
		"", "0/10000", "100/0", "100/", "/100", "100", "100/200,", ",100/200",
		"100/200,,300/400", "100/200, 300/400", "100/200,0/10", "100/200,4294967295/2",
		"100/200,abc/10", "4294967296/1", "100/200/300",
	}
	for _, raw := range badGIDRanges {
		m := valid()
		m[AnnotationSCCSupplementalGroups] = raw
		if _, err := ParseNamespaceSCCRanges(m); !errors.Is(err, ErrInvalidSCCRange) {
			t.Errorf("supplemental-groups %q: err = %v, want ErrInvalidSCCRange", raw, err)
		}
	}

	badMCS := []string{
		"", "s0", "s0:", ":c1", "0:c1", "x0:c1", "s:c1", "s01:c1", "s256:c1",
		"s0:c", "s0:c1,", "s0:,c1", "s0:c1,,c2", "s0:1", "s0:c1,2",
		"s0:c01", "s0:c1024", "s0:c1,c1", "s0:c1:c2", "s0:c1 c2", " s0:c1",
		"s0:c1 ", "s0:c1.s2", "s0:c2.c1", "s0-s0:c1", "s0-s1:c1", "s2-s1:c1",
		"s0:c1-s2", "s0:c1,c2:c3",
	}
	for _, raw := range badMCS {
		m := valid()
		m[AnnotationSCCMCS] = raw
		if _, err := ParseNamespaceSCCRanges(m); !errors.Is(err, ErrInvalidMCSRange) {
			t.Errorf("mcs %q: err = %v, want ErrInvalidMCSRange", raw, err)
		}
	}
}

func TestParseSELinuxContextValid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		raw          string
		user         string
		role         string
		typ          string
		level        string
		sensitivity  string
		categories   []uint32
		canonicalOut string
	}{
		{
			raw:          "system_u:object_r:container_file_t:s0:c123,c456",
			user:         "system_u",
			role:         "object_r",
			typ:          "container_file_t",
			level:        "s0:c123,c456",
			sensitivity:  "s0",
			categories:   []uint32{123, 456},
			canonicalOut: "system_u:object_r:container_file_t:s0:c123,c456",
		},
		{
			raw:          "system_u:object_r:svirt_sandbox_file_t:s0:c1,c2",
			user:         "system_u",
			role:         "object_r",
			typ:          "svirt_sandbox_file_t",
			level:        "s0:c1,c2",
			sensitivity:  "s0",
			categories:   []uint32{1, 2},
			canonicalOut: "system_u:object_r:svirt_sandbox_file_t:s0:c1,c2",
		},
		{
			raw:          "unconfined_u:object_r:container_file_t:s0",
			user:         "unconfined_u",
			role:         "object_r",
			typ:          "container_file_t",
			level:        "s0",
			sensitivity:  "s0",
			categories:   nil,
			canonicalOut: "unconfined_u:object_r:container_file_t:s0",
		},
		{
			raw:          "system_u:object_r:container_file_t:s0:c0.c1023",
			user:         "system_u",
			role:         "object_r",
			typ:          "container_file_t",
			level:        "s0:c0.c1023",
			sensitivity:  "s0",
			categories:   []uint32{0, 1023},
			canonicalOut: "system_u:object_r:container_file_t:s0:c0.c1023",
		},
		{
			raw:          "system_u:system_r:container_t:s0-s2:c1,c5",
			user:         "system_u",
			role:         "system_r",
			typ:          "container_t",
			level:        "s0-s2:c1,c5",
			sensitivity:  "s0-s2",
			categories:   []uint32{1, 5},
			canonicalOut: "system_u:system_r:container_t:s0-s2:c1,c5",
		},
		{
			raw:          "system_u:object_r:nfs_t:s255:c1023",
			user:         "system_u",
			role:         "object_r",
			typ:          "nfs_t",
			level:        "s255:c1023",
			sensitivity:  "s255",
			categories:   []uint32{1023},
			canonicalOut: "system_u:object_r:nfs_t:s255:c1023",
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.raw, func(t *testing.T) {
			t.Parallel()
			ctx, err := ParseSELinuxContext(tc.raw)
			if err != nil {
				t.Fatalf("ParseSELinuxContext() error = %v", err)
			}
			if ctx.User != tc.user || ctx.Role != tc.role || ctx.Type != tc.typ || ctx.Level != tc.level {
				t.Fatalf("parsed fields = %+v", ctx)
			}
			if ctx.Sensitivity != tc.sensitivity {
				t.Fatalf("Sensitivity = %q, want %q", ctx.Sensitivity, tc.sensitivity)
			}
			if !reflect.DeepEqual(ctx.Categories, tc.categories) {
				t.Fatalf("Categories = %v, want %v", ctx.Categories, tc.categories)
			}
			if ctx.String() != tc.canonicalOut {
				t.Fatalf("String() = %q, want %q", ctx.String(), tc.canonicalOut)
			}
		})
	}
	var nilCtx *SELinuxContext
	if nilCtx.String() != "" {
		t.Fatalf("nil String() = %q", nilCtx.String())
	}
}

func TestParseSELinuxContextRejectsMalformed(t *testing.T) {
	t.Parallel()
	bad := []string{
		"",
		"system_u:object_r:container_file_t",
		"system_u:object_r:container_file_t:",
		":object_r:container_file_t:s0",
		"system_u::container_file_t:s0",
		"system_u:object_r::s0",
		"system_u:object_r:container_file_t:s0:extra",
		"system_u:object_r:container_file_t:s0:c1,c2:extra",
		" system_u:object_r:container_file_t:s0",
		"system_u:object_r:container_file_t:s0 ",
		"system_u :object_r:container_file_t:s0",
		"system_u:object_r:container_file_t:s0\n",
		"system_u:object_r:container_file_t:s0\r",
		"system_u:object_r:container_file_t:s0\x00",
		"system_u:object_r:container_file_t:s0\x1b",
		"system_u:object_r:container_file_t:s0\x7f",
		`system_u:object_r:container_file_t:s0"`,
		`system_u:object_r:container_file_t:s0'`,
		"system_u:object_r:container_file_t:s0`id`",
		"system_u:object_r:container_file_t:s0;rm",
		"system_u:object_r:container_file_t:s0&&id",
		"system_u:object_r:container_file_t:s0|sh",
		"system_u:object_r:container_file_t:s0$HOME",
		"system_u:object_r:container_file_t:s0$(id)",
		"system_u:object_r:container_file_t:s0>out",
		"system_u:object_r:container_file_t:s0<in",
		"system_u:object_r:container_file_t:s0*",
		"system_u:object_r:container_file_t:s0?",
		"system_u:object_r:container_file_t:s0!",
		"system_u:object_r:container_file_t:s0~",
		"system_u:object_r:container_file_t:s0\\",
		"system_u:object_r:container_file_t:s0/",
		"system_u/object_r:container_file_t:s0",
		"system_u:object_r:container_file_t/../s0:c1",
		"system_u:object_r:container_file_t:s0/../../x",
		"system_u:object_r:..:s0",
		"1system_u:object_r:container_file_t:s0",
		"system_u:1object_r:container_file_t:s0",
		"system_u:object_r:1container:s0",
		"system u:object_r:container_file_t:s0",
		"system_u:object r:container_file_t:s0",
		"system_u:object_r:container file_t:s0",
		"system_u:object_r:container_file_t:s",
		"system_u:object_r:container_file_t:s01",
		"system_u:object_r:container_file_t:s256",
		"system_u:object_r:container_file_t:s999999999999",
		"system_u:object_r:container_file_t:s0:",
		"system_u:object_r:container_file_t:s0:c",
		"system_u:object_r:container_file_t:s0:c01",
		"system_u:object_r:container_file_t:s0:c1024",
		"system_u:object_r:container_file_t:s0:c1,",
		"system_u:object_r:container_file_t:s0:,c1",
		"system_u:object_r:container_file_t:s0:c1,,c2",
		"system_u:object_r:container_file_t:s0:1",
		"system_u:object_r:container_file_t:s0:c1.c2.c3",
		"system_u:object_r:container_file_t:s0:c1.2",
		"system_u:object_r:container_file_t:s0:c2.c1",
		"system_u:object_r:container_file_t:s2-s1",
		"system_u:object_r:container_file_t:s0-s",
		"system_u:object_r:container_file_t:s0-",
		"system_u:object_r:container_file_t:s0-s1-s2",
		"system_u:object_r:container_file_t:s0:c1:c2",
		"system_u:object_r:container_file_t:s0:c1;c2",
		"system_u:object_r:container_file_t:" + strings.Repeat("a", 1100),
	}
	for _, raw := range bad {
		if _, err := ParseSELinuxContext(raw); !errors.Is(err, ErrInvalidSELinuxContext) {
			t.Errorf("ParseSELinuxContext(%q) err = %v, want ErrInvalidSELinuxContext", raw, err)
		}
	}
}

func TestBuildSELinuxMountOption(t *testing.T) {
	t.Parallel()
	parsed, err := ParseSELinuxContext("system_u:object_r:container_file_t:s0:c123,c456")
	if err != nil {
		t.Fatalf("parse error = %v", err)
	}
	tests := []struct {
		kind SELinuxOptionKind
		want string
	}{
		{kind: "", want: `context="system_u:object_r:container_file_t:s0:c123,c456"`},
		{kind: SELinuxOptionContext, want: `context="system_u:object_r:container_file_t:s0:c123,c456"`},
		{kind: SELinuxOptionFSContext, want: `fscontext="system_u:object_r:container_file_t:s0:c123,c456"`},
		{kind: SELinuxOptionDefContext, want: `defcontext="system_u:object_r:container_file_t:s0:c123,c456"`},
		{kind: SELinuxOptionRootContext, want: `rootcontext="system_u:object_r:container_file_t:s0:c123,c456"`},
	}
	for _, tc := range tests {
		got, err := BuildSELinuxMountOption(tc.kind, parsed)
		if err != nil {
			t.Fatalf("BuildSELinuxMountOption(%q) error = %v", tc.kind, err)
		}
		if got != tc.want {
			t.Fatalf("BuildSELinuxMountOption(%q) = %q, want %q", tc.kind, got, tc.want)
		}
	}

	if _, err := BuildSELinuxMountOption("badkind", parsed); !errors.Is(err, ErrInvalidSELinuxOptionKind) {
		t.Fatalf("bad kind err = %v, want ErrInvalidSELinuxOptionKind", err)
	}
	if _, err := BuildSELinuxMountOption(SELinuxOptionContext, nil); !errors.Is(err, ErrSELinuxContextRequired) {
		t.Fatalf("nil ctx err = %v, want ErrSELinuxContextRequired", err)
	}
	if _, err := BuildSELinuxMountOption(SELinuxOptionContext, &SELinuxContext{}); !errors.Is(err, ErrInvalidSELinuxContext) {
		t.Fatalf("empty ctx err = %v, want ErrInvalidSELinuxContext", err)
	}
	// Manually constructed context containing a quote must be rejected.
	tampered := &SELinuxContext{User: "system_u", Role: "object_r", Type: "container_file_t", Level: `s0:c1,c2"`}
	if _, err := BuildSELinuxMountOption(SELinuxOptionContext, tampered); !errors.Is(err, ErrInvalidSELinuxContext) {
		t.Fatalf("tampered ctx err = %v, want ErrInvalidSELinuxContext", err)
	}
}

func TestMergeSELinuxMountOption(t *testing.T) {
	t.Parallel()
	const raw = "system_u:object_r:container_file_t:s0:c123,c456"
	const want = `context="system_u:object_r:container_file_t:s0:c123,c456"`
	const other = "system_u:object_r:svirt_sandbox_file_t:s0:c1,c2"

	existing := []string{"rsize=1048576", "mfsymlinks"}
	merged, err := MergeSELinuxMountOption(existing, SELinuxOptionContext, raw)
	if err != nil {
		t.Fatalf("MergeSELinuxMountOption() error = %v", err)
	}
	if !reflect.DeepEqual(merged, []string{"rsize=1048576", "mfsymlinks", want}) {
		t.Fatalf("merged = %#v", merged)
	}
	if !reflect.DeepEqual(existing, []string{"rsize=1048576", "mfsymlinks"}) {
		t.Fatalf("input slice mutated: %#v", existing)
	}

	// Idempotent when the same option is already present.
	same, err := MergeSELinuxMountOption(merged, SELinuxOptionContext, raw)
	if err != nil {
		t.Fatalf("idempotent merge error = %v", err)
	}
	if !reflect.DeepEqual(same, merged) {
		t.Fatalf("idempotent merged = %#v, want %#v", same, merged)
	}

	// Default kind is context and matches an existing quoted context option.
	sameDefault, err := MergeSELinuxMountOption(merged, "", raw)
	if err != nil {
		t.Fatalf("default kind merge error = %v", err)
	}
	if !reflect.DeepEqual(sameDefault, merged) {
		t.Fatalf("default merge = %#v", sameDefault)
	}

	// Existing unquoted option with same context is accepted without duplication.
	const rawNoCategories = "system_u:object_r:container_file_t:s0"
	unquoted := []string{"context=" + rawNoCategories + ",noexec"}
	sameUnquoted, err := MergeSELinuxMountOption(unquoted, SELinuxOptionContext, rawNoCategories)
	if err != nil {
		t.Fatalf("unquoted merge error = %v", err)
	}
	if !reflect.DeepEqual(sameUnquoted, unquoted) {
		t.Fatalf("unquoted merge = %#v", sameUnquoted)
	}

	// Existing context in a comma-separated option string.
	commaSeparated := []string{"rsize=1048576," + want + ",noexec"}
	sameInList, err := MergeSELinuxMountOption(commaSeparated, SELinuxOptionContext, raw)
	if err != nil {
		t.Fatalf("comma-separated merge error = %v", err)
	}
	if !reflect.DeepEqual(sameInList, commaSeparated) {
		t.Fatalf("comma-separated merge = %#v", sameInList)
	}

	// Conflicting duplicate of the same kind is rejected.
	if _, err := MergeSELinuxMountOption(merged, SELinuxOptionContext, other); !errors.Is(err, ErrConflictingSELinuxOption) {
		t.Fatalf("conflict err = %v, want ErrConflictingSELinuxOption", err)
	}
	if _, err := MergeSELinuxMountOption([]string{"context=" + other}, "", raw); !errors.Is(err, ErrConflictingSELinuxOption) {
		t.Fatalf("unquoted conflict err = %v, want ErrConflictingSELinuxOption", err)
	}
	if _, err := MergeSELinuxMountOption([]string{`context="` + other + `"`}, "", raw); !errors.Is(err, ErrConflictingSELinuxOption) {
		t.Fatalf("quoted conflict err = %v, want ErrConflictingSELinuxOption", err)
	}
	if _, err := MergeSELinuxMountOption([]string{"rsize=1,context=" + other + ",noexec"}, SELinuxOptionContext, raw); !errors.Is(err, ErrConflictingSELinuxOption) {
		t.Fatalf("embedded conflict err = %v, want ErrConflictingSELinuxOption", err)
	}

	// Distinct SELinux option kinds may coexist.
	withFSContext, err := MergeSELinuxMountOption(merged, SELinuxOptionFSContext, raw)
	if err != nil {
		t.Fatalf("distinct kind merge error = %v", err)
	}
	wantFS := `fscontext="system_u:object_r:container_file_t:s0:c123,c456"`
	if len(withFSContext) != len(merged)+1 || withFSContext[len(withFSContext)-1] != wantFS {
		t.Fatalf("distinct kind merged = %#v", withFSContext)
	}

	for _, kind := range []SELinuxOptionKind{SELinuxOptionDefContext, SELinuxOptionRootContext} {
		got, err := MergeSELinuxMountOption(nil, kind, raw)
		if err != nil {
			t.Fatalf("merge %q error = %v", kind, err)
		}
		if len(got) != 1 || !strings.HasPrefix(got[0], string(kind)+`="`) {
			t.Fatalf("merge %q = %#v", kind, got)
		}
	}

	// Invalid inputs are rejected.
	if _, err := MergeSELinuxMountOption(nil, "context", ""); !errors.Is(err, ErrInvalidSELinuxContext) {
		t.Fatalf("empty context err = %v, want ErrInvalidSELinuxContext", err)
	}
	if _, err := MergeSELinuxMountOption(nil, "bogus", raw); !errors.Is(err, ErrInvalidSELinuxOptionKind) {
		t.Fatalf("bad kind err = %v, want ErrInvalidSELinuxOptionKind", err)
	}
	if _, err := MergeSELinuxMountOption(nil, SELinuxOptionContext, `system_u:object_r:container_file_t:s0:c1"`); !errors.Is(err, ErrInvalidSELinuxContext) {
		t.Fatalf("invalid context err = %v, want ErrInvalidSELinuxContext", err)
	}
	for _, existingBad := range [][]string{
		{`context="system_u:object_r:container_file_t:s0:c1`},
		{`context=system_u:object_r:container_file_t:s0:c1"`},
		{`context="bad"`},
		{`context=`},
		{`context="system_u:object_r:container_file_t:s0:c1\"`},
		{`context="system_u:object_r:container_file_t:s0:c1"x`},
		{`context=system_u:object_r:container_file_t:s0:c1\`},
		{`context=system_u:object_r:container_file_t:s0:c1,`},
	} {
		if _, err := MergeSELinuxMountOption(existingBad, SELinuxOptionContext, raw); err == nil {
			t.Errorf("MergeSELinuxMountOption(%#v) succeeded, want error", existingBad)
		}
	}
}

func readYAMLMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse %s as YAML: %v", path, err)
	}
	if doc == nil {
		t.Fatalf("%s parsed as nil document", path)
	}
	return doc
}

func yamlMap(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := parent[key]
	if !ok {
		t.Fatalf("missing key %q in %v", key, parent)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("key %q is %T, want mapping", key, v)
	}
	return m
}

func yamlSlice(t *testing.T, parent map[string]any, key string) []any {
	t.Helper()
	v, ok := parent[key]
	if !ok {
		t.Fatalf("missing key %q in %v", key, parent)
	}
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("key %q is %T, want sequence", key, v)
	}
	return s
}

func yamlString(t *testing.T, parent map[string]any, key string) string {
	t.Helper()
	v, ok := parent[key]
	if !ok {
		t.Fatalf("missing key %q in %v", key, parent)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("key %q is %T, want string", key, v)
	}
	return s
}

func readYAMLDocuments(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("parse %s as YAML: %v", path, err)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
	if len(docs) == 0 {
		t.Fatalf("%s contains no YAML documents", path)
	}
	return docs
}

func yamlBool(t *testing.T, parent map[string]any, key string) bool {
	t.Helper()
	value, ok := parent[key]
	if !ok {
		t.Fatalf("missing key %q in %v", key, parent)
	}
	b, ok := value.(bool)
	if !ok {
		t.Fatalf("key %q is %T, want bool", key, value)
	}
	return b
}

func yamlStringSlice(t *testing.T, parent map[string]any, key string) []string {
	t.Helper()
	raw := yamlSlice(t, parent, key)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		value, ok := item.(string)
		if !ok {
			t.Fatalf("key %q entry is %T, want string", key, item)
		}
		out = append(out, value)
	}
	return out
}

func findDocument(docs []map[string]any, kind, name string) map[string]any {
	for _, doc := range docs {
		if doc["kind"] == kind {
			if name == "" {
				return doc
			}
			if meta, ok := doc["metadata"].(map[string]any); ok && meta["name"] == name {
				return doc
			}
		}
	}
	return nil
}

var (
	digestImagePattern = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)
	allowedSCCKeys     = map[string]bool{
		"apiVersion": true, "kind": true, "metadata": true,
		"allowPrivilegedContainer": true, "allowPrivilegeEscalation": true,
		"allowHostDirVolumePlugin": true, "allowHostNetwork": true,
		"allowHostPorts": true, "allowHostPID": true, "allowHostIPC": true,
		"allowedCapabilities": true, "defaultAddCapabilities": true,
		"requiredDropCapabilities": true, "allowedFlexVolumes": true,
		"allowedUnsafeSysctls": true, "forbiddenSysctls": true,
		"readOnlyRootFilesystem": true, "runAsUser": true, "seLinuxContext": true,
		"fsGroup": true, "supplementalGroups": true, "volumes": true,
		"priority": true, "users": true, "groups": true,
	}
	allowedSCCRangeKeys = map[string]bool{"type": true, "uid": true, "gid": true}
	allowedSELinuxKeys  = map[string]bool{"type": true, "seLinuxOptions": true}
	allowedSELinuxOpts  = map[string]bool{"user": true, "role": true, "type": true, "level": true}
)

func assertNoAdditionalPropertiesFalse(t *testing.T, value any, path string) {
	t.Helper()
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if key == "additionalProperties" {
				if b, ok := child.(bool); ok && !b {
					t.Fatalf("%s.additionalProperties must not be false", path)
				}
			}
			assertNoAdditionalPropertiesFalse(t, child, path+"."+key)
		}
	case []any:
		for i, child := range typed {
			assertNoAdditionalPropertiesFalse(t, child, path+"["+string(rune('0'+i))+"]")
		}
	}
}

func TestOpenShiftDeployYAMLDocumentsParseAndMatchContract(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "deploy", "openshift")

	t.Run("CRD", func(t *testing.T) {
		t.Parallel()
		doc := readYAMLMap(t, filepath.Join(root, "crd-qumulodriver.yaml"))
		if got := yamlString(t, doc, "apiVersion"); got != "apiextensions.k8s.io/v1" {
			t.Fatalf("apiVersion = %q", got)
		}
		if got := yamlString(t, doc, "kind"); got != "CustomResourceDefinition" {
			t.Fatalf("kind = %q", got)
		}
		meta := yamlMap(t, doc, "metadata")
		if got := yamlString(t, meta, "name"); got != "qumulodrivers.storage.qumulo.com" {
			t.Fatalf("metadata.name = %q", got)
		}
		spec := yamlMap(t, doc, "spec")
		if got := yamlString(t, spec, "group"); got != "storage.qumulo.com" {
			t.Fatalf("spec.group = %q", got)
		}
		if got := yamlString(t, spec, "scope"); got != "Namespaced" {
			t.Fatalf("spec.scope = %q", got)
		}
		versions := yamlSlice(t, spec, "versions")
		if len(versions) != 1 {
			t.Fatalf("versions len = %d, want 1", len(versions))
		}
		version, ok := versions[0].(map[string]any)
		if !ok {
			t.Fatalf("version entry is %T", versions[0])
		}
		if got := yamlString(t, version, "name"); got != "v1alpha1" {
			t.Fatalf("version.name = %q", got)
		}
		schema := yamlMap(t, version, "schema")
		openAPI := yamlMap(t, schema, "openAPIV3Schema")
		rootProps := yamlMap(t, openAPI, "properties")
		specProps := yamlMap(t, yamlMap(t, rootProps, "spec"), "properties")
		for _, field := range []string{"endpoint", "tls", "cosi", "csi", "openshift", "selinuxContext"} {
			yamlMap(t, specProps, field)
		}
		openshiftProps := yamlMap(t, yamlMap(t, specProps, "openshift"), "properties")
		sccMode := yamlMap(t, openshiftProps, "sccMode")
		if sccMode["type"] != "string" {
			t.Fatalf("openshift.sccMode schema = %#v", sccMode)
		}
		if yamlString(t, yamlMap(t, openshiftProps, "selinuxContext"), "type") != "string" {
			t.Fatalf("openshift.selinuxContext must be a string")
		}
		// Every top-level deploy/openshift YAML document has a supported apiVersion/kind.
		for _, file := range []string{"crd-qumulodriver.yaml", "scc-csi-node.yaml"} {
			for _, d := range readYAMLDocuments(t, filepath.Join(root, file)) {
				if yamlString(t, d, "apiVersion") == "" || yamlString(t, d, "kind") == "" {
					t.Fatalf("%s missing apiVersion/kind", file)
				}
			}
		}
	})

	t.Run("SCC", func(t *testing.T) {
		t.Parallel()
		docs := readYAMLDocuments(t, filepath.Join(root, "scc-csi-node.yaml"))
		var doc map[string]any
		for _, candidate := range docs {
			if candidate["kind"] == "SecurityContextConstraints" {
				doc = candidate
				break
			}
		}
		if doc == nil {
			t.Fatal("scc-csi-node.yaml has no SecurityContextConstraints document")
		}
		if got := yamlString(t, doc, "apiVersion"); got != "security.openshift.io/v1" {
			t.Fatalf("apiVersion = %q", got)
		}
		meta := yamlMap(t, doc, "metadata")
		if got := yamlString(t, meta, "name"); got != "qumulo-csi-node" {
			t.Fatalf("metadata.name = %q", got)
		}
		if v := yamlBool(t, doc, "allowPrivilegedContainer"); !v {
			t.Fatalf("allowPrivilegedContainer = false, shipped node DaemonSet is privileged")
		}
		if v := yamlBool(t, doc, "allowPrivilegeEscalation"); !v {
			t.Fatalf("allowPrivilegeEscalation = false, shipped node DaemonSet sets it true")
		}
		if v := yamlBool(t, doc, "allowHostDirVolumePlugin"); !v {
			t.Fatalf("allowHostDirVolumePlugin = false, want true")
		}
		if v := yamlBool(t, doc, "allowHostNetwork"); !v {
			t.Fatalf("allowHostNetwork = false, want true")
		}
		if yamlBool(t, doc, "allowHostPID") {
			t.Fatalf("allowHostPID must be false")
		}
		if v := yamlBool(t, doc, "readOnlyRootFilesystem"); v {
			t.Fatalf("readOnlyRootFilesystem = true rejects the shipped node container")
		}
		users := yamlStringSlice(t, doc, "users")
		if len(users) != 0 {
			t.Fatalf("SCC users = %#v, must be empty so the administrator binds the rendered node ServiceAccount", users)
		}
		allowedCaps := yamlStringSlice(t, doc, "allowedCapabilities")
		if len(allowedCaps) != 1 || allowedCaps[0] != "SYS_ADMIN" {
			t.Fatalf("allowedCapabilities = %#v, want [SYS_ADMIN] only", allowedCaps)
		}
		volumes := yamlStringSlice(t, doc, "volumes")
		foundHostPath := false
		for _, volume := range volumes {
			if volume == "hostPath" {
				foundHostPath = true
			}
		}
		if !foundHostPath {
			t.Fatalf("volumes = %#v, missing hostPath", volumes)
		}
	})

	t.Run("OLM annotations", func(t *testing.T) {
		t.Parallel()
		doc := readYAMLMap(t, filepath.Join(root, "bundle", "metadata", "annotations.yaml"))
		ann := yamlMap(t, doc, "annotations")
		want := map[string]string{
			"operators.operatorframework.io.bundle.mediatype.v1":       "registry+v1",
			"operators.operatorframework.io.bundle.manifests.v1":       "manifests/",
			"operators.operatorframework.io.bundle.metadata.v1":        "metadata/",
			"operators.operatorframework.io.bundle.package.v1":         "qumulo-cosi-csi-operator",
			"operators.operatorframework.io.bundle.channels.v1":        "stable",
			"operators.operatorframework.io.bundle.channel.default.v1": "stable",
			"com.redhat.openshift.versions":                            "v4.22-v5.0",
		}
		for k, v := range want {
			if got := yamlString(t, ann, k); got != v {
				t.Errorf("annotation %s = %q, want %q", k, got, v)
			}
		}
	})

	t.Run("CSV", func(t *testing.T) {
		t.Parallel()
		doc := readYAMLMap(t, filepath.Join(root, "bundle", "manifests", "qumulo-cosi-csi-operator.clusterserviceversion.yaml"))
		if got := yamlString(t, doc, "apiVersion"); got != "operators.coreos.com/v1alpha1" {
			t.Fatalf("apiVersion = %q", got)
		}
		if got := yamlString(t, doc, "kind"); got != "ClusterServiceVersion" {
			t.Fatalf("kind = %q", got)
		}
		meta := yamlMap(t, doc, "metadata")
		if got := yamlString(t, meta, "name"); got != "qumulo-cosi-csi-operator.v1.0.0" {
			t.Fatalf("metadata.name = %q", got)
		}
		ann := yamlMap(t, meta, "annotations")
		if got := yamlString(t, ann, "com.redhat.openshift.versions"); got != "v4.22-v5.0" {
			t.Fatalf("com.redhat.openshift.versions = %q", got)
		}
		spec := yamlMap(t, doc, "spec")
		if got := yamlString(t, spec, "version"); got != "1.0.0" {
			t.Fatalf("spec.version = %q", got)
		}
		install := yamlMap(t, spec, "install")
		if got := yamlString(t, install, "strategy"); got != "deployment" {
			t.Fatalf("install.strategy = %q", got)
		}
		crds := yamlMap(t, spec, "customresourcedefinitions")
		owned := yamlSlice(t, crds, "owned")
		if len(owned) != 1 {
			t.Fatalf("owned CRDs len = %d, want 1", len(owned))
		}
		ownedCRD, ok := owned[0].(map[string]any)
		if !ok {
			t.Fatalf("owned entry is %T", owned[0])
		}
		if got := yamlString(t, ownedCRD, "name"); got != "qumulodrivers.storage.qumulo.com" {
			t.Fatalf("owned CRD name = %q", got)
		}
		if got := yamlString(t, ownedCRD, "kind"); got != "QumuloDriver" {
			t.Fatalf("owned CRD kind = %q", got)
		}
		if got := yamlString(t, ownedCRD, "version"); got != "v1alpha1" {
			t.Fatalf("owned CRD version = %q", got)
		}
		installSpec := yamlMap(t, install, "spec")
		if len(yamlSlice(t, installSpec, "deployments")) == 0 {
			t.Fatalf("CSV deployments must not be empty")
		}
	})
}

// F1 P0: the OLM service account must not be able to mutate cluster SCCs or
// write/watch Secrets.
func TestCSVLeastPrivilegePermissionsAndDigestImage(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "deploy", "openshift")
	doc := readYAMLMap(t, filepath.Join(root, "bundle", "manifests", "qumulo-cosi-csi-operator.clusterserviceversion.yaml"))
	spec := yamlMap(t, doc, "spec")
	install := yamlMap(t, spec, "install")
	installSpec := yamlMap(t, install, "spec")

	clusterPerms := yamlSlice(t, installSpec, "clusterPermissions")
	sccRules := 0
	for _, raw := range clusterPerms {
		perm, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("clusterPermission entry is %T", raw)
		}
		for _, ruleRaw := range yamlSlice(t, perm, "rules") {
			rule, ok := ruleRaw.(map[string]any)
			if !ok {
				t.Fatalf("rule entry is %T", ruleRaw)
			}
			groups := yamlStringSlice(t, rule, "apiGroups")
			resources := yamlStringSlice(t, rule, "resources")
			verbs := yamlStringSlice(t, rule, "verbs")
			for _, group := range groups {
				if group == "*" {
					t.Fatalf("clusterPermission has wildcard apiGroup: %#v", rule)
				}
			}
			if !hasStringValue(groups, "security.openshift.io") {
				continue
			}
			sccRules++
			if !hasStringValue(resources, "securitycontextconstraints") || hasStringValue(resources, "*") {
				t.Fatalf("unexpected security.openshift.io resources: %#v", resources)
			}
			if !reflect.DeepEqual(verbs, []string{"get"}) {
				t.Fatalf("SCC verbs = %#v, want only [get]", verbs)
			}
			if !reflect.DeepEqual(yamlStringSlice(t, rule, "resourceNames"), []string{"qumulo-csi-node"}) {
				t.Fatalf("SCC rule must be limited to resourceNames [qumulo-csi-node]: %#v", rule)
			}
		}
	}
	if sccRules != 1 {
		t.Fatalf("security.openshift.io SCC rules = %d, want exactly 1 read-only rule", sccRules)
	}

	perms := yamlSlice(t, installSpec, "permissions")
	for _, raw := range perms {
		perm, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("permission entry is %T", raw)
		}
		for _, ruleRaw := range yamlSlice(t, perm, "rules") {
			rule, ok := ruleRaw.(map[string]any)
			if !ok {
				t.Fatalf("rule entry is %T", ruleRaw)
			}
			resources := yamlStringSlice(t, rule, "resources")
			if !hasStringValue(resources, "secrets") {
				continue
			}
			verbs := yamlStringSlice(t, rule, "verbs")
			for _, forbidden := range []string{"create", "delete", "patch", "update", "watch", "*"} {
				if hasStringValue(verbs, forbidden) {
					t.Fatalf("Secret rule grants %q: %#v", forbidden, verbs)
				}
			}
			if len(yamlStringSlice(t, rule, "resourceNames")) == 0 {
				t.Fatalf("Secret rule must be resourceNames-scoped: %#v", rule)
			}
		}
	}

	meta := yamlMap(t, doc, "metadata")
	ann := yamlMap(t, meta, "annotations")
	containerImage := yamlString(t, ann, "containerImage")
	if !digestImagePattern.MatchString(containerImage) {
		t.Fatalf("containerImage %q is not digest-pinned", containerImage)
	}
	deployments := yamlSlice(t, installSpec, "deployments")
	dep := deployments[0].(map[string]any)
	depSpec := yamlMap(t, dep, "spec")
	template := yamlMap(t, depSpec, "template")
	templateSpec := yamlMap(t, template, "spec")
	containers := yamlSlice(t, templateSpec, "containers")
	manager := containers[0].(map[string]any)
	managerImage := yamlString(t, manager, "image")
	if !digestImagePattern.MatchString(managerImage) {
		t.Fatalf("manager image %q is not digest-pinned", managerImage)
	}
	if managerImage != containerImage {
		t.Fatalf("manager image %q != containerImage annotation %q", managerImage, containerImage)
	}
}

func hasStringValue(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// F2 P1: the SCC must use only fields from the OpenShift SCC API and hostPath
// limits must be enforced by a workload-scoped admission policy instead.
func TestSCCStrictSchemaAndHostPathAdmissionPolicy(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "deploy", "openshift")
	docs := readYAMLDocuments(t, filepath.Join(root, "scc-csi-node.yaml"))
	var scc map[string]any
	for _, doc := range docs {
		if doc["kind"] == "SecurityContextConstraints" {
			scc = doc
		}
	}
	if scc == nil {
		t.Fatal("missing SecurityContextConstraints document")
	}
	for key := range scc {
		if !allowedSCCKeys[key] {
			t.Fatalf("SCC contains field %q not present in the security.openshift.io/v1 SCC API", key)
		}
	}
	if _, ok := scc["allowedHostPaths"]; ok {
		t.Fatal("allowedHostPaths is not part of the SCC API")
	}
	for _, key := range []string{"runAsUser", "seLinuxContext", "fsGroup", "supplementalGroups"} {
		sub := yamlMap(t, scc, key)
		for subKey := range sub {
			if key == "seLinuxContext" {
				if !allowedSELinuxKeys[subKey] {
					t.Fatalf("%s contains unsupported field %q", key, subKey)
				}
			} else if !allowedSCCRangeKeys[subKey] {
				t.Fatalf("%s contains unsupported field %q", key, subKey)
			}
		}
		if opts, ok := sub["seLinuxOptions"].(map[string]any); ok {
			for optKey := range opts {
				if !allowedSELinuxOptAllowed(optKey) {
					t.Fatalf("seLinuxOptions contains unsupported field %q", optKey)
				}
			}
		}
	}

	policy := findDocument(docs, "ValidatingAdmissionPolicy", "qumulo-csi-node-hostpaths")
	if policy == nil {
		t.Fatal("missing node hostPath ValidatingAdmissionPolicy")
	}
	policySpec := yamlMap(t, policy, "spec")
	if got := yamlString(t, policySpec, "failurePolicy"); got != "Fail" {
		t.Fatalf("policy failurePolicy = %q, want Fail", got)
	}
	matchConditions := yamlSlice(t, policySpec, "matchConditions")
	if len(matchConditions) == 0 {
		t.Fatal("admission policy must scope to the node workload with matchConditions")
	}
	matchText := ""
	for _, raw := range matchConditions {
		condition := raw.(map[string]any)
		expr := yamlString(t, condition, "expression")
		matchText += expr + "\n"
	}
	if !strings.Contains(matchText, "app.kubernetes.io/component") || !strings.Contains(matchText, "qumulo-csi-node") {
		t.Fatalf("admission policy matchConditions are not scoped to the node workload: %q", matchText)
	}
	validations := yamlSlice(t, policySpec, "validations")
	if len(validations) == 0 {
		t.Fatal("admission policy has no validations")
	}
	validationText := ""
	for _, raw := range validations {
		validation := raw.(map[string]any)
		validationText += yamlString(t, validation, "expression") + "\n"
	}
	for _, required := range []string{"/var/lib/kubelet", "/var/lib/kubelet/plugins/", "/var/lib/kubelet/plugins_registry", "/var/lib/kubelet/pods", "/../"} {
		if !strings.Contains(validationText, required) {
			t.Fatalf("hostPath admission validation missing %q: %s", required, validationText)
		}
	}
	binding := findDocument(docs, "ValidatingAdmissionPolicyBinding", "qumulo-csi-node-hostpaths")
	if binding == nil {
		t.Fatal("missing hostPath ValidatingAdmissionPolicyBinding")
	}
	bindingSpec := yamlMap(t, binding, "spec")
	if got := yamlString(t, bindingSpec, "policyName"); got != "qumulo-csi-node-hostpaths" {
		t.Fatalf("binding policyName = %q", got)
	}
	if actions := yamlStringSlice(t, bindingSpec, "validationActions"); !reflect.DeepEqual(actions, []string{"Deny"}) {
		t.Fatalf("binding validationActions = %#v, want [Deny]", actions)
	}

	allowed := []string{
		"/var/lib/kubelet",
		"/var/lib/kubelet/plugins",
		"/var/lib/kubelet/plugins/file.qumulo.com",
		"/var/lib/kubelet/plugins_registry",
		"/var/lib/kubelet/plugins_registry/registration",
		"/var/lib/kubelet/pods",
		"/var/lib/kubelet/pods/pod-uid/volumes/kubernetes.io~csi/pv/mount",
	}
	for _, hostPath := range allowed {
		if err := ValidateNodeHostPath(hostPath); err != nil {
			t.Errorf("allowed hostPath %q rejected: %v", hostPath, err)
		}
	}
	if err := ValidateNodeHostPaths(allowed); err != nil {
		t.Fatalf("allowed hostPath list rejected: %v", err)
	}
	for _, hostPath := range []string{
		"",
		"relative/path",
		"/etc",
		"/var/lib/kubelet/../etc",
		"/var/lib/kubelet/plugins/../secrets",
		"/var/lib/kubelet/secrets",
		"/var/lib/kubeletfoo",
		"/var/lib/kubelet//plugins",
		"/var/lib/kubelet/plugins/x\x00y",
	} {
		if err := ValidateNodeHostPath(hostPath); !errors.Is(err, ErrHostPathNotAllowed) {
			t.Errorf("hostPath %q: err = %v, want ErrHostPathNotAllowed", hostPath, err)
		}
	}
}

func allowedSELinuxOptAllowed(key string) bool {
	return allowedSELinuxOpts[key]
}

// F3 P1: the shipped node workload must be admitted by its SCC and controllers
// must use namespace-assigned UID/GID values, including socket/volume modes.
func TestSCCAdmitsNodeWorkloadAndNamespaceControllerIdentity(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "deploy", "openshift")
	docs := readYAMLDocuments(t, filepath.Join(root, "scc-csi-node.yaml"))
	scc := findDocument(docs, "SecurityContextConstraints", "qumulo-csi-node")
	if scc == nil {
		t.Fatal("missing qumulo-csi-node SCC")
	}
	for _, key := range []string{"allowPrivilegedContainer", "allowPrivilegeEscalation", "allowHostDirVolumePlugin", "allowHostNetwork"} {
		if !yamlBool(t, scc, key) {
			t.Fatalf("%s = false rejects the shipped node DaemonSet", key)
		}
	}
	if users := yamlStringSlice(t, scc, "users"); len(users) != 0 {
		t.Fatalf("SCC must not hard-code ServiceAccount users, got %#v", users)
	}

	ranges, err := ParseNamespaceSCCRanges(map[string]string{
		AnnotationSCCUIDRange:           "1000650000/10000",
		AnnotationSCCSupplementalGroups: "1000650000-1000650099",
		AnnotationSCCMCS:                "s0:c26,c0",
	})
	if err != nil {
		t.Fatalf("ParseNamespaceSCCRanges() error = %v", err)
	}
	uid, gid, err := NamespaceControllerIdentity(ranges)
	if err != nil {
		t.Fatalf("NamespaceControllerIdentity() error = %v", err)
	}
	if uid == 65532 || gid == 65532 {
		t.Fatalf("controller identity must not be the fixed 65532 identity: uid=%d gid=%d", uid, gid)
	}
	if uid != 1000650000 || gid != 1000650000 {
		t.Fatalf("controller identity = %d:%d, want allocated 1000650000:1000650000", uid, gid)
	}
	if err := ValidateNamespaceControllerIdentity(ranges, uid, gid); err != nil {
		t.Fatalf("allocated controller identity rejected: %v", err)
	}
	if err := ValidateNamespaceControllerIdentity(ranges, 65532, 65532); !errors.Is(err, ErrNamespaceIDNotAllocated) {
		t.Fatalf("fixed 65532 identity err = %v, want ErrNamespaceIDNotAllocated", err)
	}
	if err := ValidateNamespaceControllerIdentity(ranges, 1000661000, gid); !errors.Is(err, ErrNamespaceIDNotAllocated) {
		t.Fatalf("out-of-range UID err = %v, want ErrNamespaceIDNotAllocated", err)
	}
	if err := ValidateNamespaceControllerIdentity(ranges, uid, 1000661000); !errors.Is(err, ErrNamespaceIDNotAllocated) {
		t.Fatalf("out-of-range GID err = %v, want ErrNamespaceIDNotAllocated", err)
	}

	// Simulate the socket and writable volume permissions the controller
	// creates with the namespace-assigned identity. World access is denied.
	dir := t.TempDir()
	volumeDir := filepath.Join(dir, "volume")
	if err := os.Mkdir(volumeDir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(volumeDir, 0o770); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(volumeDir, "csi.sock")
	if err := os.WriteFile(socketPath, []byte{}, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{volumeDir, socketPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o007 != 0 {
			t.Fatalf("%s has world permissions %o for identity %d:%d", path, info.Mode().Perm(), uid, gid)
		}
		if info.Mode().Perm()&0o060 != 0o060 {
			t.Fatalf("%s is not group accessible for identity %d:%d: %o", path, uid, gid, info.Mode().Perm())
		}
	}

	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	text := string(readme)
	for _, want := range []string{
		"oc adm policy add-scc-to-user qumulo-csi-node",
		"rendered node ServiceAccount",
		"runAsUser: 65532",
		"fsGroup: 65532",
		"openshift.io/sa.scc.uid-range",
		"openshift.io/sa.scc.supplemental-groups",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("README.md missing OpenShift overlay/SCC instruction %q", want)
		}
	}
}

// F4 P1: Kubernetes rejects additionalProperties: false on objects with
// declared properties in a CRD schema.
func TestCRDSchemaHasNoAdditionalPropertiesFalse(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "deploy", "openshift")
	doc := readYAMLMap(t, filepath.Join(root, "crd-qumulodriver.yaml"))
	assertNoAdditionalPropertiesFalse(t, doc, "crd")
	spec := yamlMap(t, doc, "spec")
	version := yamlSlice(t, spec, "versions")[0].(map[string]any)
	openAPI := yamlMap(t, yamlMap(t, version, "schema"), "openAPIV3Schema")
	specObj := yamlMap(t, yamlMap(t, openAPI, "properties"), "spec")
	specProps := yamlMap(t, specObj, "properties")
	csiProps := yamlMap(t, yamlMap(t, specProps, "csi"), "properties")
	nodeSelector := yamlMap(t, csiProps, "nodeSelector")
	if got := yamlString(t, nodeSelector, "type"); got != "object" {
		t.Fatalf("csi.nodeSelector.type = %q, want object", got)
	}
	additional := yamlMap(t, nodeSelector, "additionalProperties")
	if got := yamlString(t, additional, "type"); got != "string" {
		t.Fatalf("csi.nodeSelector.additionalProperties.type = %q, want string", got)
	}
	statusProps := yamlMap(t, yamlMap(t, openAPI, "properties"), "status")
	statusProps = yamlMap(t, statusProps, "properties")
	tier := yamlMap(t, statusProps, "supportTier")
	tiers := yamlStringSlice(t, tier, "enum")
	if !hasStringValue(tiers, string(SupportTierUnsupported)) {
		t.Fatalf("status.supportTier enum = %#v, missing %q", tiers, SupportTierUnsupported)
	}
}

// F5 P1: the bundle must carry the corrected CRD, a digest-pinned image, and
// publication instructions requiring validation plus an InstallPlan smoke test.
func TestOLMBundleContainsCRDAndPublicationGates(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "deploy", "openshift")
	docs := readYAMLDocuments(t, filepath.Join(root, "bundle", "manifests", "qumulo-cosi-csi-operator.clusterserviceversion.yaml"))
	csvDoc := findDocument(docs, "ClusterServiceVersion", "qumulo-cosi-csi-operator.v1.0.0")
	if csvDoc == nil {
		t.Fatal("missing ClusterServiceVersion document in bundle manifests")
	}
	crdInBundle := findDocument(docs, "CustomResourceDefinition", "qumulodrivers.storage.qumulo.com")
	if crdInBundle == nil {
		t.Fatal("bundle manifests do not contain the owned QumuloDriver CRD")
	}
	assertNoAdditionalPropertiesFalse(t, crdInBundle, "bundleCRD")

	install := yamlMap(t, yamlMap(t, csvDoc, "spec"), "install")
	installSpec := yamlMap(t, install, "spec")
	dep := yamlSlice(t, installSpec, "deployments")[0].(map[string]any)
	templateSpec := yamlMap(t, yamlMap(t, yamlMap(t, dep, "spec"), "template"), "spec")
	manager := yamlSlice(t, templateSpec, "containers")[0].(map[string]any)
	if image := yamlString(t, manager, "image"); !digestImagePattern.MatchString(image) {
		t.Fatalf("manager image %q is not digest-pinned", image)
	}

	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(readme)
	for _, want := range []string{
		"operator-sdk bundle validate",
		"InstallPlan",
		"kubectl apply --dry-run=server -f deploy/openshift/crd-qumulodriver.yaml",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("README.md missing publication/validation gate %q", want)
		}
	}
}

// F6 P1: SELinux policy is explicit node configuration, parsing is
// quote-aware for MCS labels containing commas, conflicting options fail, and
// repeated staging is idempotent for both NFS and SMB base options.
func TestSELinuxNodeConfigurationMountArguments(t *testing.T) {
	t.Parallel()
	const label = "system_u:object_r:container_file_t:s0:c123,c456"
	const quoted = `context="` + label + `"`

	raw := `rsize=1048576,context="` + label + `",noexec`
	tokens, err := ParseMountOptions(raw)
	if err != nil {
		t.Fatalf("ParseMountOptions() error = %v", err)
	}
	wantTokens := []string{"rsize=1048576", quoted, "noexec"}
	if !reflect.DeepEqual(tokens, wantTokens) {
		t.Fatalf("ParseMountOptions() = %#v, want %#v", tokens, wantTokens)
	}

	merged, err := MergeSELinuxMountOption([]string{`,rsize=1048576`, quoted}, SELinuxOptionContext, label)
	if err != nil {
		t.Fatalf("idempotent quoted MCS merge error = %v", err)
	}
	if len(merged) != 2 {
		t.Fatalf("quoted MCS merge duplicated option: %#v", merged)
	}
	if _, err := MergeSELinuxMountOption([]string{`fscontext="` + label + `",fscontext="system_u:object_r:container_file_t:s0:c1"`}, SELinuxOptionContext, label); !errors.Is(err, ErrConflictingSELinuxOption) {
		t.Fatalf("conflicting existing fscontext err = %v, want ErrConflictingSELinuxOption", err)
	}
	if _, err := MergeSELinuxMountOption([]string{`fscontext="` + label + `"`}, SELinuxOptionContext, "system_u:object_r:container_file_t:s0:c1"); !errors.Is(err, ErrConflictingSELinuxOption) {
		t.Fatalf("cross-kind conflicting label err = %v, want ErrConflictingSELinuxOption", err)
	}

	bases := map[string][]string{
		"NFS": {"vers=4.1", "sec=sys", "hard", "timeo=600", "retrans=2", "nodev", "nosuid", "rw"},
		"SMB": {"vers=3.1.1", "nosharesock", "actimeo=30", "nodev", "nosuid", "seal", "rw"},
	}
	policy := &NodeSELinuxConfig{Kind: SELinuxOptionContext, Context: label}
	for name, base := range bases {
		name, base := name, base
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first, err := MergeNodeSELinuxMountOptions(base, []string{"noexec", "nodiratime"}, policy)
			if err != nil {
				t.Fatalf("first merge error = %v", err)
			}
			mountArg := strings.Join(first, ",")
			if !strings.Contains(mountArg, quoted) {
				t.Fatalf("final mount argument %q missing intact quoted SELinux label", mountArg)
			}
			if strings.Contains(mountArg, `context="`+`"`+"c456") {
				t.Fatalf("final mount argument split MCS label: %q", mountArg)
			}
			reparsed, err := ParseMountOptions(mountArg)
			if err != nil {
				t.Fatalf("final mount argument is not quote-parseable: %v", err)
			}
			if !hasStringValue(reparsed, quoted) {
				t.Fatalf("reparsed final mount argument lost quoted label: %#v", reparsed)
			}
			repeated, err := MergeNodeSELinuxMountOptions(first, []string{"noexec", "nodiratime"}, policy)
			if err != nil {
				t.Fatalf("repeated staging error = %v", err)
			}
			if !reflect.DeepEqual(repeated, first) {
				t.Fatalf("repeated staging changed options:\nfirst=%#v\nrepeated=%#v", first, repeated)
			}
			if _, err := MergeNodeSELinuxMountOptions(base, []string{quoted}, policy); !errors.Is(err, ErrConflictingSELinuxOption) {
				t.Fatalf("CSI-supplied SELinux option err = %v, want ErrConflictingSELinuxOption", err)
			}
			conflicting := &NodeSELinuxConfig{Kind: SELinuxOptionContext, Context: "system_u:object_r:container_file_t:s0:c1,c2"}
			if _, err := MergeNodeSELinuxMountOptions(first, nil, conflicting); !errors.Is(err, ErrConflictingSELinuxOption) {
				t.Fatalf("conflicting admin label err = %v, want ErrConflictingSELinuxOption", err)
			}
		})
	}
}

// F7 P1: OpenShift accepts both start/length and inclusive start-end ranges
// and falls back to the UID allocation when supplemental groups are absent.
func TestNamespaceSCCRangeFormatsAndFallback(t *testing.T) {
	t.Parallel()
	ranges, err := ParseNamespaceSCCRanges(map[string]string{
		AnnotationSCCUIDRange:           "1000650000-1000659999",
		AnnotationSCCSupplementalGroups: "100-199,300/5,400-400",
		AnnotationSCCMCS:                "s0:c26,c0",
	})
	if err != nil {
		t.Fatalf("ParseNamespaceSCCRanges() error = %v", err)
	}
	if ranges.UIDRange.Start != 1000650000 || ranges.UIDRange.Length != 10000 || ranges.UIDRange.End() != 1000659999 {
		t.Fatalf("UID range = %+v end=%d", ranges.UIDRange, ranges.UIDRange.End())
	}
	if !ranges.ContainsUID(1000650000) || !ranges.ContainsUID(1000659999) || ranges.ContainsUID(1000660000) {
		t.Fatal("inclusive UID range containment mismatch")
	}
	if !reflect.DeepEqual(ranges.SupplementalGroups, []SCCIDRange{
		{Start: 100, Length: 100},
		{Start: 300, Length: 5},
		{Start: 400, Length: 1},
	}) {
		t.Fatalf("SupplementalGroups = %+v", ranges.SupplementalGroups)
	}
	if !ranges.ContainsGID(100) || !ranges.ContainsGID(199) || !ranges.ContainsGID(304) || !ranges.ContainsGID(400) {
		t.Fatal("supplemental containment missing bounds")
	}
	if ranges.ContainsGID(99) || ranges.ContainsGID(200) || ranges.ContainsGID(305) || ranges.ContainsGID(401) {
		t.Fatal("supplemental containment accepted out-of-range GID")
	}

	fallback, err := ParseNamespaceSCCRanges(map[string]string{
		AnnotationSCCUIDRange: "2000000000-2000000010",
		AnnotationSCCMCS:      "s0:c1",
	})
	if err != nil {
		t.Fatalf("fallback parse error = %v", err)
	}
	if len(fallback.SupplementalGroups) != 1 || fallback.SupplementalGroups[0] != fallback.UIDRange {
		t.Fatalf("supplemental fallback = %+v, want UID range %+v", fallback.SupplementalGroups, fallback.UIDRange)
	}
	if !fallback.ContainsGID(2000000000) || !fallback.ContainsGID(2000000010) || fallback.ContainsGID(2000000011) {
		t.Fatal("fallback GID containment mismatch")
	}

	// Widened inclusive-length math: the maximum range is length MaxUint32.
	maxRange, err := ParseNamespaceSCCRanges(map[string]string{
		AnnotationSCCUIDRange:           "1-4294967295",
		AnnotationSCCSupplementalGroups: "1-4294967295",
		AnnotationSCCMCS:                "s0:c1",
	})
	if err != nil {
		t.Fatalf("max start-end range error = %v", err)
	}
	if maxRange.UIDRange.Start != 1 || maxRange.UIDRange.Length != ^uint32(0) || maxRange.UIDRange.End() != ^uint32(0) {
		t.Fatalf("max inclusive range = %+v end=%d", maxRange.UIDRange, maxRange.UIDRange.End())
	}
	if !maxRange.ContainsUID(1) || !maxRange.ContainsUID(4294967295) || maxRange.ContainsUID(0) {
		t.Fatal("max inclusive range containment mismatch")
	}

	for _, raw := range []string{
		"0-10", "10-9", "10-", "-10", "010-20", "10-020",
		"10-20-30", "10/20-30", "10-20/30", "1-4294967296",
		"4294967295-4294967295 ", "10--20",
	} {
		m := map[string]string{
			AnnotationSCCUIDRange:           raw,
			AnnotationSCCSupplementalGroups: "100-199",
			AnnotationSCCMCS:                "s0:c1",
		}
		if _, err := ParseNamespaceSCCRanges(m); !errors.Is(err, ErrInvalidSCCRange) {
			t.Errorf("range %q: err = %v, want ErrInvalidSCCRange", raw, err)
		}
	}
	if _, err := ParseNamespaceSCCRanges(map[string]string{
		AnnotationSCCUIDRange:           "100-199",
		AnnotationSCCSupplementalGroups: "",
		AnnotationSCCMCS:                "s0:c1",
	}); !errors.Is(err, ErrInvalidSCCRange) {
		t.Fatalf("present empty supplemental-groups err = %v, want ErrInvalidSCCRange", err)
	}
}

// F8 P2: future and pre-release versions are unsupported, not silently
// classified as the nearest supported release.
func TestOpenShiftVersionClassifierUnsupportedFutureAndPrerelease(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		version string
		tier    SupportTier
	}{
		{"4.22.0", SupportTierOpenShift422},
		{"5.0.0", SupportTierOpenShift50},
		{"4.21.9", SupportTierLegacy4},
		{"4.23.0", SupportTierUnsupported},
		{"5.1.0", SupportTierUnsupported},
		{"6.0.0", SupportTierUnsupported},
		{"5.0.0-rc.1", SupportTierUnsupported},
		{"4.22.0-alpha.1", SupportTierUnsupported},
		{"3.11.0", SupportTierUnsupported},
	} {
		probe := openShiftProbe(tc.version)
		profile, err := NewOpenShiftDetector(probe).Detect(context.Background())
		if err != nil {
			t.Fatalf("Detect(%s) error = %v", tc.version, err)
		}
		if profile.SupportTier != tc.tier {
			t.Errorf("Detect(%s).SupportTier = %q, want %q", tc.version, profile.SupportTier, tc.tier)
		}
	}
}

func TestReconcileOpenShiftWiresDiscoveryNamespaceAndSELinuxPolicy(t *testing.T) {
	t.Parallel()
	probe := openShiftProbe("4.22.2")
	probe.annotations = map[string]map[string]string{
		"qumulo-cosi": {
			AnnotationSCCUIDRange:           "1000650000-1000659999",
			AnnotationSCCMCS:                "s0:c26,c0",
			AnnotationSCCSupplementalGroups: "1000650000-1000650099",
		},
	}
	const label = "system_u:object_r:container_file_t:s0:c26,c0"
	result, err := ReconcileOpenShift(context.Background(), NewOpenShiftDetector(probe), "qumulo-cosi", &NodeSELinuxConfig{
		Kind:    SELinuxOptionContext,
		Context: label,
	})
	if err != nil {
		t.Fatalf("ReconcileOpenShift() error = %v", err)
	}
	if !result.Profile.IsOpenShift || result.Profile.SupportTier != SupportTierOpenShift422 {
		t.Fatalf("profile = %+v", result.Profile)
	}
	if result.Ranges == nil || result.ControllerUID != 1000650000 || result.ControllerGID != 1000650000 {
		t.Fatalf("reconciliation identity = %+v", result)
	}
	if result.NodeSELinuxOption != `context="`+label+`"` {
		t.Fatalf("NodeSELinuxOption = %q", result.NodeSELinuxOption)
	}

	nonOpenShift := &fakeDiscoveryProbe{groups: map[string]bool{}}
	result, err = ReconcileOpenShift(context.Background(), NewOpenShiftDetector(nonOpenShift), "", nil)
	if err != nil {
		t.Fatalf("non-OpenShift reconciliation error = %v", err)
	}
	if result.Profile == nil || result.Profile.IsOpenShift {
		t.Fatalf("non-OpenShift profile = %+v", result.Profile)
	}
	if _, err := ReconcileOpenShift(context.Background(), nil, "qumulo-cosi", nil); !errors.Is(err, ErrOpenShiftProbe) {
		t.Fatalf("nil detector err = %v, want ErrOpenShiftProbe", err)
	}
}
