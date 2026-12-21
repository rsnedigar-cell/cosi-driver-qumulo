package csidriver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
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
		{name: "future 5.1", version: "5.1.2", tier: SupportTierOpenShift50, wantVersion: "5.1.2", major: 5, minor: 1, patch: 2},
		{name: "future 6.0", version: "6.0.0", tier: SupportTierOpenShift50, wantVersion: "6.0.0", major: 6},
		{name: "future 4.23", version: "4.23.1", tier: SupportTierOpenShift422, wantVersion: "4.23.1", major: 4, minor: 23, patch: 1},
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
	for _, key := range []string{AnnotationSCCUIDRange, AnnotationSCCSupplementalGroups, AnnotationSCCMCS} {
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
			d := readYAMLMap(t, filepath.Join(root, file))
			if yamlString(t, d, "apiVersion") == "" || yamlString(t, d, "kind") == "" {
				t.Fatalf("%s missing apiVersion/kind", file)
			}
		}
	})

	t.Run("SCC", func(t *testing.T) {
		t.Parallel()
		doc := readYAMLMap(t, filepath.Join(root, "scc-csi-node.yaml"))
		if got := yamlString(t, doc, "apiVersion"); got != "security.openshift.io/v1" {
			t.Fatalf("apiVersion = %q", got)
		}
		if got := yamlString(t, doc, "kind"); got != "SecurityContextConstraints" {
			t.Fatalf("kind = %q", got)
		}
		meta := yamlMap(t, doc, "metadata")
		if got := yamlString(t, meta, "name"); got != "qumulo-csi-node" {
			t.Fatalf("metadata.name = %q", got)
		}
		if v, ok := doc["allowPrivilegedContainer"].(bool); !ok || v {
			t.Fatalf("allowPrivilegedContainer = %#v, want false", doc["allowPrivilegedContainer"])
		}
		if v, ok := doc["allowHostDirVolumePlugin"].(bool); !ok || !v {
			t.Fatalf("allowHostDirVolumePlugin = %#v, want true", doc["allowHostDirVolumePlugin"])
		}
		if v, ok := doc["allowHostNetwork"].(bool); !ok || !v {
			t.Fatalf("allowHostNetwork = %#v, want true", doc["allowHostNetwork"])
		}
		if v, ok := doc["allowHostPID"].(bool); ok && v {
			t.Fatalf("allowHostPID must be false")
		}
		users := yamlSlice(t, doc, "users")
		foundSA := false
		for _, u := range users {
			if u == "system:serviceaccount:qumulo-cosi:qumulo-csi-node" {
				foundSA = true
			}
		}
		if !foundSA {
			t.Fatalf("SCC users = %#v, missing CSI node service account", users)
		}
		allowedCaps := yamlSlice(t, doc, "allowedCapabilities")
		if len(allowedCaps) != 1 || allowedCaps[0] != "SYS_ADMIN" {
			t.Fatalf("allowedCapabilities = %#v, want [SYS_ADMIN] only", allowedCaps)
		}
		hostPaths := yamlSlice(t, doc, "allowedHostPaths")
		if len(hostPaths) == 0 {
			t.Fatalf("allowedHostPaths must not be empty")
		}
		for _, hp := range hostPaths {
			m, ok := hp.(map[string]any)
			if !ok {
				t.Fatalf("hostPath entry is %T", hp)
			}
			prefix := yamlString(t, m, "pathPrefix")
			if !strings.HasPrefix(prefix, "/var/lib/kubelet/") {
				t.Fatalf("hostPath %q is outside kubelet root", prefix)
			}
		}
		seLinux := yamlMap(t, doc, "seLinuxContext")
		if got := yamlString(t, seLinux, "type"); got != "MustRunAs" {
			t.Fatalf("seLinuxContext.type = %q", got)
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
