package csidriver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
)

func nd3MustResolver(t *testing.T, cfg NamespaceIdentityConfig) *NamespaceIdentityResolver {
	t.Helper()
	r, err := NewNamespaceIdentityResolver(cfg)
	if err != nil {
		t.Fatalf("NewNamespaceIdentityResolver: %v", err)
	}
	return r
}

func nd3Resolve(t *testing.T, r *NamespaceIdentityResolver, namespace string) *policy.TenantIdentity {
	t.Helper()
	identity, err := r.ResolveNamespace(context.Background(), namespace)
	if err != nil {
		t.Fatalf("ResolveNamespace(%q): %v", namespace, err)
	}
	return identity
}

func TestNamespaceIdentityDeterministicIsolation(t *testing.T) {
	ctx := context.Background()
	r := nd3MustResolver(t, NamespaceIdentityConfig{})

	const count = 300
	seenUID := make(map[uint32]string, count)
	seenGID := make(map[uint32]string, count)
	seenAuthID := make(map[string]string, count)
	identities := make([]*policy.TenantIdentity, 0, count)

	for i := 0; i < count; i++ {
		ns := fmt.Sprintf("tenant-%03d", i)
		identity, err := r.ResolveNamespace(ctx, ns)
		if err != nil {
			t.Fatalf("ResolveNamespace(%q): %v", ns, err)
		}
		if identity.Namespace != ns {
			t.Fatalf("namespace = %q, want %q", identity.Namespace, ns)
		}
		if identity.UID < DefaultMinAllowedID || identity.UID < DefaultNamespaceBaseUID || identity.UID > DefaultNamespaceMaxUID {
			t.Fatalf("%s UID %d outside default range", ns, identity.UID)
		}
		if identity.GID < DefaultMinAllowedID || identity.GID < DefaultNamespaceBaseGID || identity.GID > DefaultNamespaceMaxGID {
			t.Fatalf("%s GID %d outside default range", ns, identity.GID)
		}
		if identity.AuthID != "ns:"+ns {
			t.Fatalf("%s AuthID = %q, want ns:%s", ns, identity.AuthID, ns)
		}
		if identity.DefaultMode != DefaultDirectoryMode {
			t.Fatalf("%s mode = %q, want %q", ns, identity.DefaultMode, DefaultDirectoryMode)
		}
		if previous, ok := seenUID[identity.UID]; ok {
			t.Fatalf("UID collision %d between %s and %s", identity.UID, previous, ns)
		}
		if previous, ok := seenGID[identity.GID]; ok {
			t.Fatalf("GID collision %d between %s and %s", identity.GID, previous, ns)
		}
		if previous, ok := seenAuthID[identity.AuthID]; ok {
			t.Fatalf("AuthID collision %q between %s and %s", identity.AuthID, previous, ns)
		}
		seenUID[identity.UID] = ns
		seenGID[identity.GID] = ns
		seenAuthID[identity.AuthID] = ns
		identities = append(identities, identity)

		again, err := r.ResolveNamespace(ctx, ns)
		if err != nil {
			t.Fatalf("second ResolveNamespace(%q): %v", ns, err)
		}
		if *again != *identity {
			t.Fatalf("non-deterministic identity for %s: %+v != %+v", ns, again, identity)
		}
	}

	// A fresh resolver with the same configuration reproduces the allocation.
	fresh := nd3MustResolver(t, NamespaceIdentityConfig{})
	for i, want := range identities {
		ns := fmt.Sprintf("tenant-%03d", i)
		got, err := fresh.ResolveNamespace(ctx, ns)
		if err != nil {
			t.Fatalf("fresh ResolveNamespace(%q): %v", ns, err)
		}
		if *got != *want {
			t.Fatalf("fresh resolver changed identity for %s: %+v != %+v", ns, got, want)
		}
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := r.ResolveNamespace(canceled, "tenant-000"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ResolveNamespace canceled error = %v, want context.Canceled", err)
	}
}

func TestNamespaceIdentityTinyRangeCollisionProbe(t *testing.T) {
	cfg := NamespaceIdentityConfig{
		BaseUID: 1000,
		MaxUID:  1002,
		BaseGID: 2000,
		MaxGID:  2002,
		Overrides: map[string]NamespaceOverride{
			"pinned": {UID: 1001, GID: 2001},
		},
	}
	r := nd3MustResolver(t, cfg)
	ctx := context.Background()

	if _, err := r.ResolveNamespace(ctx, "pinned"); err != nil {
		t.Fatalf("resolve pinned: %v", err)
	}
	usedUID := map[uint32]bool{1001: true}
	usedGID := map[uint32]bool{2001: true}
	for _, ns := range []string{"alpha", "beta"} {
		identity, err := r.ResolveNamespace(ctx, ns)
		if err != nil {
			t.Fatalf("resolve %s: %v", ns, err)
		}
		if identity.UID < 1000 || identity.UID > 1002 || identity.UID == 1001 {
			t.Fatalf("%s got unexpected UID %d", ns, identity.UID)
		}
		if identity.GID < 2000 || identity.GID > 2002 || identity.GID == 2001 {
			t.Fatalf("%s got unexpected GID %d", ns, identity.GID)
		}
		if usedUID[identity.UID] || usedGID[identity.GID] {
			t.Fatalf("%s collided: uid=%d gid=%d", ns, identity.UID, identity.GID)
		}
		usedUID[identity.UID] = true
		usedGID[identity.GID] = true
	}
	if _, err := r.ResolveNamespace(ctx, "gamma"); !errors.Is(err, ErrIdentityRangeExhausted) {
		t.Fatalf("exhausted range error = %v, want ErrIdentityRangeExhausted", err)
	}
}

func TestNamespaceIdentityOverridesAndReservedIDs(t *testing.T) {
	ctx := context.Background()
	r := nd3MustResolver(t, NamespaceIdentityConfig{
		Overrides: map[string]NamespaceOverride{
			"pinned": {
				AuthID:                  "corp:finance",
				UID:                     120000,
				GID:                     120500,
				DefaultMode:             "2770",
				AllowedSupplementalGIDs: []uint32{120501, 120501, 130000},
				KerberosPrincipal:       "svc-pinned@EXAMPLE.COM",
				ADDomain:                "EXAMPLE",
				ADAccountName:           `EXAMPLE\svc-pinned`,
				ADGroupSID:              "S-1-5-21-1111111111-2222222222-3333333333-1001",
			},
		},
	})
	pinned := nd3Resolve(t, r, "pinned")
	if pinned.AuthID != "corp:finance" || pinned.UID != 120000 || pinned.GID != 120500 || pinned.DefaultMode != "2770" {
		t.Fatalf("override not applied: %+v", pinned)
	}
	if pinned.KerberosPrincipal != "svc-pinned@EXAMPLE.COM" ||
		pinned.ADDomain != "EXAMPLE" ||
		pinned.ADAccountName != `EXAMPLE\svc-pinned` ||
		pinned.ADGroupSID != "S-1-5-21-1111111111-2222222222-3333333333-1001" {
		t.Fatalf("AD override not applied: %+v", pinned)
	}
	derived := nd3Resolve(t, r, "other")
	if derived.UID == pinned.UID || derived.GID == pinned.GID {
		t.Fatalf("derived identity collided with override: %+v vs %+v", derived, pinned)
	}

	// AuthID-only override is valid and still derives a non-reserved identity.
	r = nd3MustResolver(t, NamespaceIdentityConfig{
		Overrides: map[string]NamespaceOverride{
			"auth-only": {AuthID: "custom-auth"},
		},
	})
	authOnly := nd3Resolve(t, r, "auth-only")
	if authOnly.AuthID != "custom-auth" || authOnly.UID < DefaultMinAllowedID || authOnly.GID < DefaultMinAllowedID {
		t.Fatalf("auth-only override = %+v", authOnly)
	}

	badConfigs := []struct {
		name string
		cfg  NamespaceIdentityConfig
		want error
	}{
		{
			name: "partial override UID 0",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {UID: 0, GID: 100001},
			}},
			want: ErrReservedID,
		},
		{
			name: "partial override GID 0",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {UID: 100001, GID: 0},
			}},
			want: ErrReservedID,
		},
		{
			name: "override UID below min",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {UID: 999, GID: 100001},
			}},
			want: ErrReservedID,
		},
		{
			name: "override GID below min",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {UID: 100001, GID: 999},
			}},
			want: ErrReservedID,
		},
		{
			name: "duplicate override UID",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {UID: 100001, GID: 100001},
				"ns-b": {UID: 100001, GID: 100002},
			}},
			want: nil,
		},
		{
			name: "duplicate override GID",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {UID: 100001, GID: 100001},
				"ns-b": {UID: 100002, GID: 100001},
			}},
			want: nil,
		},
		{
			name: "duplicate override AuthID",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {AuthID: "duplicate"},
				"ns-b": {AuthID: "duplicate"},
			}},
			want: nil,
		},
		{
			name: "supplemental GID 0",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {AllowedSupplementalGIDs: []uint32{0}},
			}},
			want: ErrReservedID,
		},
		{
			name: "supplemental GID below min",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {AllowedSupplementalGIDs: []uint32{42}},
			}},
			want: ErrReservedID,
		},
		{
			name: "range base root",
			cfg:  NamespaceIdentityConfig{BaseUID: 0, MaxUID: 150000, BaseGID: 100000, MaxGID: 150000},
			want: ErrReservedID,
		},
		{
			name: "range base below min",
			cfg:  NamespaceIdentityConfig{BaseUID: 500, MaxUID: 150000, BaseGID: 100000, MaxGID: 150000},
			want: ErrReservedID,
		},
		{
			name: "range inverted",
			cfg:  NamespaceIdentityConfig{BaseUID: 120000, MaxUID: 110000, BaseGID: 100000, MaxGID: 150000},
			want: nil,
		},
		{
			name: "custom min rejects override",
			cfg: NamespaceIdentityConfig{
				MinAllowedID: 5000,
				Overrides: map[string]NamespaceOverride{
					"ns-a": {UID: 4000, GID: 6000},
				},
			},
			want: ErrReservedID,
		},
		{
			name: "invalid override SID",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {ADGroupSID: "S-1-5-21-bad"},
			}},
			want: ErrInvalidADSID,
		},
		{
			name: "invalid namespace override",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"Bad_NS": {UID: 100001, GID: 100001},
			}},
			want: ErrInvalidNamespaceName,
		},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewNamespaceIdentityResolver(tc.cfg)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}

	for _, ns := range []string{"", "UPPER", "bad_ns", "-leading", "trailing-", "a\\b", "a/b", "a b", "a*b", "ns\n", strings.Repeat("a", 64)} {
		if _, err := r.ResolveNamespace(ctx, ns); !errors.Is(err, ErrInvalidNamespaceName) {
			t.Fatalf("ResolveNamespace(%q) error = %v, want ErrInvalidNamespaceName", ns, err)
		}
	}
}

func TestNamespaceIdentityModes(t *testing.T) {
	ctx := context.Background()
	identity := nd3Resolve(t, nd3MustResolver(t, NamespaceIdentityConfig{}), "modes")
	if identity.DefaultMode != "0770" {
		t.Fatalf("default mode = %q, want 0770", identity.DefaultMode)
	}

	setgid := nd3MustResolver(t, NamespaceIdentityConfig{SetGID: true})
	identity = nd3Resolve(t, setgid, "modes")
	if identity.DefaultMode != "2770" {
		t.Fatalf("setgid default mode = %q, want 2770", identity.DefaultMode)
	}
	plan, err := setgid.ResolveVolumeMountGroup(ctx, "modes", "", protocolSMB)
	if err != nil {
		t.Fatalf("ResolveVolumeMountGroup: %v", err)
	}
	if plan.DirectoryMode != "2770" {
		t.Fatalf("plan directory mode = %q, want 2770", plan.DirectoryMode)
	}
	if !strings.Contains(plan.SMBMountOptionString(), "dir_mode=2770") {
		t.Fatalf("SMB options missing dir_mode=2770: %v", plan.SMBMountOptions)
	}

	for _, mode := range []string{"0777", "777", "0776", "0772", "1777"} {
		t.Run("reject_"+mode, func(t *testing.T) {
			_, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{DefaultMode: mode})
			if !errors.Is(err, ErrWorldWritableMode) {
				t.Fatalf("DefaultMode %q error = %v, want ErrWorldWritableMode", mode, err)
			}
			_, err = NewNamespaceIdentityResolver(NamespaceIdentityConfig{
				Overrides: map[string]NamespaceOverride{
					"ns-a": {DefaultMode: mode},
				},
			})
			if !errors.Is(err, ErrWorldWritableMode) {
				t.Fatalf("override DefaultMode %q error = %v, want ErrWorldWritableMode", mode, err)
			}
		})
	}
	legacy := nd3MustResolver(t, NamespaceIdentityConfig{
		DefaultMode:              "0777",
		AllowLegacyWorldWritable: true,
	})
	identity = nd3Resolve(t, legacy, "legacy")
	if identity.DefaultMode != "0777" {
		t.Fatalf("legacy mode = %q, want 0777", identity.DefaultMode)
	}

	if _, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{
		DefaultMode:              "0777",
		AllowLegacyWorldWritable: true,
		DisallowWorldAccess:      true,
	}); !errors.Is(err, ErrWorldAccessMode) {
		t.Fatalf("DisallowWorldAccess world mode error = %v, want ErrWorldAccessMode", err)
	}
	for _, mode := range []string{"0755", "0774", "0771"} {
		if _, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{
			DefaultMode:         mode,
			DisallowWorldAccess: true,
		}); !errors.Is(err, ErrWorldAccessMode) {
			t.Fatalf("DisallowWorldAccess mode %q error = %v, want ErrWorldAccessMode", mode, err)
		}
	}
	for _, mode := range []string{"0770", "2770", "0750"} {
		if _, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{
			DefaultMode:         mode,
			DisallowWorldAccess: true,
		}); err != nil {
			t.Fatalf("valid mode %q rejected: %v", mode, err)
		}
	}
	for _, mode := range []string{"0888", "0770x", "77777", "0o770", "-770"} {
		if _, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{DefaultMode: mode}); !errors.Is(err, ErrInvalidIdentityMode) {
			t.Fatalf("invalid mode %q error = %v, want ErrInvalidIdentityMode", mode, err)
		}
	}
}

func TestResolveVolumeMountGroupParsingAndIsolation(t *testing.T) {
	ctx := context.Background()
	r := nd3MustResolver(t, NamespaceIdentityConfig{
		Overrides: map[string]NamespaceOverride{
			"team-a": {AllowedSupplementalGIDs: []uint32{130000}},
		},
	})
	teamA := nd3Resolve(t, r, "team-a")
	teamB := nd3Resolve(t, r, "team-b")

	// Empty mount group uses the namespace's assigned GID.
	plan, err := r.ResolveVolumeMountGroup(ctx, "team-a", "", protocolNFS)
	if err != nil {
		t.Fatalf("empty mount group: %v", err)
	}
	if plan.GID != teamA.GID || plan.UID != teamA.UID {
		t.Fatalf("empty fallback plan IDs = %d:%d, want %d:%d", plan.UID, plan.GID, teamA.UID, teamA.GID)
	}
	if plan.DirectoryMode != "0770" || plan.FileMode != "0660" || !plan.ApplyOwnershipOnCreate {
		t.Fatalf("plan defaults wrong: %+v", plan)
	}
	if plan.QumuloIdentity.AuthID != teamA.AuthID {
		t.Fatalf("Qumulo AuthID = %q, want %q", plan.QumuloIdentity.AuthID, teamA.AuthID)
	}
	if plan.QumuloIdentity.UID == nil || *plan.QumuloIdentity.UID != int(teamA.UID) ||
		plan.QumuloIdentity.GID == nil || *plan.QumuloIdentity.GID != int(teamA.GID) {
		t.Fatalf("Qumulo UID/GID wrong: %+v", plan.QumuloIdentity)
	}
	if plan.NFSSecFlavor != "sys" || !strings.Contains(plan.NFSMountOptionString(), "sec=sys") {
		t.Fatalf("NFS sys options wrong: %v", plan.NFSMountOptions)
	}
	for _, want := range []string{"vers=4.1", "hard", "timeo=600", "retrans=2", "nodev", "nosuid"} {
		if !strings.Contains(plan.NFSMountOptionString(), want) {
			t.Fatalf("NFS options missing %q: %v", want, plan.NFSMountOptions)
		}
	}
	smbOptions := plan.SMBMountOptionString()
	for _, want := range []string{
		fmt.Sprintf("uid=%d", teamA.UID),
		fmt.Sprintf("gid=%d", teamA.GID),
		"dir_mode=0770",
		"file_mode=0660",
		"vers=3.1.1",
		"nodev",
		"nosuid",
	} {
		if !strings.Contains(smbOptions, want) {
			t.Fatalf("SMB options missing %q: %s", want, smbOptions)
		}
	}

	// Explicitly requesting the namespace's own GID is accepted.
	plan, err = r.ResolveVolumeMountGroup(ctx, "team-a", fmt.Sprint(teamA.GID), protocolNFS)
	if err != nil || plan.GID != teamA.GID {
		t.Fatalf("request assigned GID: plan=%+v err=%v", plan, err)
	}
	// An explicitly allowed supplemental GID is accepted and becomes plan GID.
	plan, err = r.ResolveVolumeMountGroup(ctx, "team-a", "130000", protocolSMB)
	if err != nil {
		t.Fatalf("supplemental GID rejected: %v", err)
	}
	if plan.GID != 130000 {
		t.Fatalf("plan GID = %d, want supplemental 130000", plan.GID)
	}
	if !strings.Contains(plan.SMBMountOptionString(), "gid=130000") {
		t.Fatalf("SMB options do not use supplemental GID: %v", plan.SMBMountOptions)
	}

	// Another namespace's assigned GID is rejected as hijacking.
	_, err = r.ResolveVolumeMountGroup(ctx, "team-a", fmt.Sprint(teamB.GID), protocolNFS)
	if !errors.Is(err, ErrCrossNamespaceGID) {
		t.Fatalf("cross-namespace GID error = %v, want ErrCrossNamespaceGID", err)
	}

	invalid := []string{" ", " 100000", "100000 ", "+100000", "-1", "-100000", "abc", "100000abc", "1.5", "1e5", "0", "000", "999", "", "4294967296", "999999999999999999999999"}
	for _, value := range invalid {
		if value == "" {
			// Empty is the documented fallback and is tested above.
			continue
		}
		_, err := r.ResolveVolumeMountGroup(ctx, "team-a", value, protocolNFS)
		if err == nil {
			t.Fatalf("volumeMountGroup %q accepted", value)
		}
		if !errors.Is(err, ErrInvalidVolumeMountGroup) && !errors.Is(err, ErrReservedID) {
			t.Fatalf("volumeMountGroup %q error = %v, want validation error", value, err)
		}
		if value == "0" || value == "000" || value == "999" {
			if !errors.Is(err, ErrReservedID) {
				t.Fatalf("reserved volumeMountGroup %q error = %v, want ErrReservedID", value, err)
			}
		}
	}
	if _, err := r.ResolveVolumeMountGroup(ctx, "team-a", "0", protocolSMB); !errors.Is(err, ErrInvalidVolumeMountGroup) || !errors.Is(err, ErrReservedID) {
		t.Fatalf("root mount group error = %v, want both validation and reserved errors", err)
	}
	if _, err := r.ResolveVolumeMountGroup(ctx, "team-a", "", "s3"); err == nil {
		t.Fatal("unsupported protocol accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := r.ResolveVolumeMountGroup(canceled, "team-a", "", protocolNFS); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ResolveVolumeMountGroup error = %v, want context.Canceled", err)
	}
}

func TestNamespaceIdentityKerberosADMapperAndMountOptions(t *testing.T) {
	ctx := context.Background()
	mapper, err := NewKerberosADMapper(KerberosADMapperConfig{
		Realm:    "EXAMPLE.COM",
		Prefix:   "k8s-",
		Domain:   "EXAMPLE",
		GroupSID: "S-1-5-21-1111111111-2222222222-3333333333-1001",
	})
	if err != nil {
		t.Fatalf("NewKerberosADMapper: %v", err)
	}
	mapping, err := mapper.MapNamespace(ctx, "team-alpha")
	if err != nil {
		t.Fatalf("MapNamespace: %v", err)
	}
	if mapping.Namespace != "team-alpha" {
		t.Fatalf("mapping namespace = %q", mapping.Namespace)
	}
	if mapping.KerberosPrincipal != "k8s-team-alpha@EXAMPLE.COM" {
		t.Fatalf("principal = %q", mapping.KerberosPrincipal)
	}
	if mapping.ADAccountName != `EXAMPLE\k8s-team-alpha` || mapping.ADDomain != "EXAMPLE" {
		t.Fatalf("AD account/domain = %q / %q", mapping.ADAccountName, mapping.ADDomain)
	}
	if mapping.ADGroupSID != "S-1-5-21-1111111111-2222222222-3333333333-1001" {
		t.Fatalf("SID = %q", mapping.ADGroupSID)
	}
	if mapping.QumuloIdentity.Domain != "ACTIVE_DIRECTORY" ||
		mapping.QumuloIdentity.Name != `EXAMPLE\k8s-team-alpha` ||
		mapping.QumuloIdentity.SID != mapping.ADGroupSID {
		t.Fatalf("Qumulo AD identity = %+v", mapping.QumuloIdentity)
	}

	// Mapping fields flow through the resolver into NFS krb5p and SMB options.
	r := nd3MustResolver(t, NamespaceIdentityConfig{
		Overrides: map[string]NamespaceOverride{
			"team-alpha": {KerberosPrincipal: "override@EXAMPLE.COM"},
		},
		Mapper: mapper,
	})
	identity := nd3Resolve(t, r, "team-alpha")
	if identity.KerberosPrincipal != "override@EXAMPLE.COM" {
		t.Fatalf("static principal did not take precedence: %+v", identity)
	}
	if identity.ADAccountName != `EXAMPLE\k8s-team-alpha` || identity.ADGroupSID == "" {
		t.Fatalf("mapper fields not merged: %+v", identity)
	}
	plan, err := r.ResolveVolumeMountGroup(ctx, "team-alpha", "", protocolNFS)
	if err != nil {
		t.Fatalf("ResolveVolumeMountGroup NFS: %v", err)
	}
	if plan.NFSSecFlavor != "krb5p" || !strings.Contains(plan.NFSMountOptionString(), "sec=krb5p") {
		t.Fatalf("NFS Kerberos options wrong: %v", plan.NFSMountOptions)
	}
	if plan.QumuloIdentity.Domain != "ACTIVE_DIRECTORY" ||
		plan.QumuloIdentity.Name != `EXAMPLE\k8s-team-alpha` ||
		plan.QumuloIdentity.SID != mapping.ADGroupSID {
		t.Fatalf("plan Qumulo AD identity wrong: %+v", plan.QumuloIdentity)
	}
	plan, err = r.ResolveVolumeMountGroup(ctx, "team-beta", "", protocolSMB)
	if err != nil {
		t.Fatalf("ResolveVolumeMountGroup SMB: %v", err)
	}
	if !strings.Contains(plan.SMBMountOptionString(), "dir_mode=0770") ||
		!strings.Contains(plan.SMBMountOptionString(), "file_mode=0660") ||
		!strings.Contains(plan.SMBMountOptionString(), fmt.Sprintf("gid=%d", plan.GID)) {
		t.Fatalf("SMB options wrong: %v", plan.SMBMountOptions)
	}

	// Invalid namespace names and injection attempts are rejected.
	for _, ns := range []string{
		"", "Upper", "bad_ns", "-bad", "bad-", "a..b", "a/b", "a@b", `a\b`,
		"a b", "ns\n", "ns\t", "a*b", "a?b", "team-alpha;rm", strings.Repeat("a", 64),
	} {
		if _, err := mapper.MapNamespace(ctx, ns); !errors.Is(err, ErrInvalidNamespaceName) {
			t.Fatalf("MapNamespace(%q) error = %v, want ErrInvalidNamespaceName", ns, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := mapper.MapNamespace(canceled, "team-alpha"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled MapNamespace error = %v, want context.Canceled", err)
	}

	// Invalid SIDs and mapper config values are rejected.
	validSID := "S-1-5-21-1111111111-2222222222-3333333333-1001"
	if err := ValidateADGroupSID(validSID); err != nil {
		t.Fatalf("valid SID rejected: %v", err)
	}
	for _, sid := range []string{
		"", "S-1-5-21-1-2-3", "S-1-5-21-1-2-3-4-5", "S-1-5-22-1-2-3-4",
		"s-1-5-21-1-2-3-4", "S-1-5-21-a-b-c-d", "S-1-5-21-1-2-3-4294967296",
		" " + validSID, validSID + " ", "S-1-5-21-1-2-3-4 ",
	} {
		if err := ValidateADGroupSID(sid); !errors.Is(err, ErrInvalidADSID) {
			t.Fatalf("ValidateADGroupSID(%q) error = %v, want ErrInvalidADSID", sid, err)
		}
	}
	badMapperConfigs := []KerberosADMapperConfig{
		{Realm: "", Prefix: "k8s-", Domain: "EXAMPLE", GroupSID: validSID},
		{Realm: "EXAMPLE.COM", Prefix: "bad prefix", Domain: "EXAMPLE", GroupSID: validSID},
		{Realm: "EXAMPLE.COM", Prefix: "k8s/", Domain: "EXAMPLE", GroupSID: validSID},
		{Realm: "EXAMPLE.COM", Prefix: "k8s-", Domain: "", GroupSID: validSID},
		{Realm: "EXAMPLE.COM", Prefix: "k8s-", Domain: `EX\AMPLE`, GroupSID: validSID},
		{Realm: "EXAMPLE.COM", Prefix: "k8s-", Domain: "EXAMPLE", GroupSID: "S-1-5-21-bad"},
	}
	for i, cfg := range badMapperConfigs {
		if _, err := NewKerberosADMapper(cfg); err == nil {
			t.Fatalf("bad mapper config %d accepted: %+v", i, cfg)
		}
	}
}

type nd3FakeMapper struct {
	mu        sync.Mutex
	calls     int32
	delay     time.Duration
	err       error
	nilResult bool
	mapping   *ExternalIdentityMapping
}

func (m *nd3FakeMapper) MapNamespace(ctx context.Context, namespace string) (*ExternalIdentityMapping, error) {
	atomic.AddInt32(&m.calls, 1)
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	if m.nilResult {
		return nil, nil
	}
	if m.mapping != nil {
		out := cloneIdentityMapping(m.mapping)
		out.Namespace = namespace
		return out, nil
	}
	return &ExternalIdentityMapping{
		Namespace:         namespace,
		KerberosPrincipal: "k8s-" + namespace + "@EXAMPLE.COM",
		ADDomain:          "EXAMPLE",
		ADAccountName:     `EXAMPLE\k8s-` + namespace,
		ADGroupSID:        "S-1-5-21-1111111111-2222222222-3333333333-1001",
	}, nil
}

func TestCachedIdentityMapperTTLAndFailClosed(t *testing.T) {
	ctx := context.Background()
	fake := &nd3FakeMapper{}
	cached := NewCachedIdentityMapper(fake, time.Minute, true)
	now := time.Unix(1_700_000_000, 0)
	cached.now = func() time.Time { return now }

	first, err := cached.MapNamespace(ctx, "team-a")
	if err != nil {
		t.Fatalf("first MapNamespace: %v", err)
	}
	if first.KerberosPrincipal != "k8s-team-a@EXAMPLE.COM" {
		t.Fatalf("first mapping = %+v", first)
	}
	// Mutating the returned copy must not poison the cache.
	first.KerberosPrincipal = "mutated"
	second, err := cached.MapNamespace(ctx, "team-a")
	if err != nil {
		t.Fatalf("cached MapNamespace: %v", err)
	}
	if second.KerberosPrincipal != "k8s-team-a@EXAMPLE.COM" {
		t.Fatalf("cache was poisoned: %+v", second)
	}
	if got := atomic.LoadInt32(&fake.calls); got != 1 {
		t.Fatalf("mapper calls = %d, want 1", got)
	}

	now = now.Add(30 * time.Second)
	if _, err := cached.MapNamespace(ctx, "team-a"); err != nil {
		t.Fatalf("within TTL MapNamespace: %v", err)
	}
	if got := atomic.LoadInt32(&fake.calls); got != 1 {
		t.Fatalf("mapper calls within TTL = %d, want 1", got)
	}

	now = now.Add(31 * time.Second)
	if _, err := cached.MapNamespace(ctx, "team-a"); err != nil {
		t.Fatalf("after TTL MapNamespace: %v", err)
	}
	if got := atomic.LoadInt32(&fake.calls); got != 2 {
		t.Fatalf("mapper calls after TTL = %d, want 2", got)
	}

	// Context cancellation is respected even on a cache hit.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := cached.MapNamespace(canceled, "team-a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled MapNamespace error = %v, want context.Canceled", err)
	}
	if got := atomic.LoadInt32(&fake.calls); got != 2 {
		t.Fatalf("canceled call reached mapper: calls=%d", got)
	}

	// Required mapper fails closed on backend errors.
	failing := &nd3FakeMapper{err: errors.New("ad backend unavailable")}
	required := NewCachedIdentityMapper(failing, time.Minute, true)
	if _, err := required.MapNamespace(ctx, "team-a"); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("required error = %v, want ErrIdentityMappingFailed", err)
	}
	if _, err := required.MapNamespace(ctx, "team-b"); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("required error not retried/failed: %v", err)
	}
	if got := atomic.LoadInt32(&failing.calls); got != 2 {
		t.Fatalf("failed lookups should not be cached: calls=%d", got)
	}

	// Optional mapper fails open (nil mapping, nil error).
	optional := NewCachedIdentityMapper(failing, time.Minute, false)
	mapping, err := optional.MapNamespace(ctx, "team-a")
	if err != nil || mapping != nil {
		t.Fatalf("optional mapper error = %v mapping=%+v, want nil,nil", err, mapping)
	}

	// Required mapper also treats a nil mapping as failure; nil backend fails.
	empty := NewCachedIdentityMapper(&nd3FakeMapper{nilResult: true}, time.Minute, true)
	if _, err := empty.MapNamespace(ctx, "team-a"); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("required nil mapping error = %v, want ErrIdentityMappingFailed", err)
	}
	nilInner := NewCachedIdentityMapper(nil, time.Minute, true)
	if _, err := nilInner.MapNamespace(ctx, "team-a"); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("nil inner mapper error = %v, want ErrIdentityMappingFailed", err)
	}

	// Resolver integration fails closed when required mapper errors, and falls
	// back to local identity when the mapper is optional.
	failResolver := nd3MustResolver(t, NamespaceIdentityConfig{
		Mapper: NewCachedIdentityMapper(&nd3FakeMapper{err: errors.New("directory down")}, time.Minute, true),
	})
	if _, err := failResolver.ResolveNamespace(ctx, "team-a"); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("resolver required mapper error = %v, want ErrIdentityMappingFailed", err)
	}
	if _, err := failResolver.ResolveVolumeMountGroup(ctx, "team-a", "", protocolNFS); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("ResolveVolumeMountGroup required mapper error = %v, want ErrIdentityMappingFailed", err)
	}
	optionalResolver := nd3MustResolver(t, NamespaceIdentityConfig{
		Mapper: NewCachedIdentityMapper(&nd3FakeMapper{err: errors.New("directory down")}, time.Minute, false),
	})
	plan, err := optionalResolver.ResolveVolumeMountGroup(ctx, "team-a", "", protocolNFS)
	if err != nil {
		t.Fatalf("optional mapper fallback failed: %v", err)
	}
	if plan.TenantIdentity.KerberosPrincipal != "" || plan.NFSSecFlavor != "sys" {
		t.Fatalf("optional mapper fallback unexpectedly had Kerberos identity: %+v", plan.TenantIdentity)
	}
}

func TestNamespaceIdentityCSIHelpers(t *testing.T) {
	if got := CSIDriverFSGroupPolicy(true); got != "File" {
		t.Fatalf("CSIDriverFSGroupPolicy(true) = %q, want File", got)
	}
	if got := CSIDriverFSGroupPolicy(false); got != "None" {
		t.Fatalf("CSIDriverFSGroupPolicy(false) = %q, want None", got)
	}
	caps := NodeCapabilitiesAdvertisingVolumeMountGroup()
	if len(caps) != 1 {
		t.Fatalf("capabilities len = %d, want 1", len(caps))
	}
	if caps[0].GetRpc().GetType() != csi.NodeServiceCapability_RPC_VOLUME_MOUNT_GROUP {
		t.Fatalf("capability type = %v, want VOLUME_MOUNT_GROUP", caps[0].GetRpc().GetType())
	}
}

func TestNamespaceIdentityConcurrentResolution(t *testing.T) {
	ctx := context.Background()
	fake := &nd3FakeMapper{delay: time.Millisecond}
	resolver := nd3MustResolver(t, NamespaceIdentityConfig{
		SetGID: true,
		Overrides: map[string]NamespaceOverride{
			"team-0": {AllowedSupplementalGIDs: []uint32{130000}},
			"team-1": {UID: 150001, GID: 150002, DefaultMode: "2770"},
		},
		Mapper: NewCachedIdentityMapper(fake, time.Minute, false),
	})

	namespaces := make([]string, 0, 24)
	for i := 0; i < 24; i++ {
		namespaces = append(namespaces, fmt.Sprintf("team-%d", i))
	}
	baseline := make(map[string]*policy.TenantIdentity, len(namespaces))
	for _, ns := range namespaces {
		identity, err := resolver.ResolveNamespace(ctx, ns)
		if err != nil {
			t.Fatalf("baseline ResolveNamespace(%q): %v", ns, err)
		}
		baseline[ns] = identity
	}

	const workers = 32
	const iterations = 60
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				ns := namespaces[(worker+i)%len(namespaces)]
				identity, err := resolver.ResolveNamespace(ctx, ns)
				if err != nil {
					errCh <- fmt.Errorf("ResolveNamespace(%q): %w", ns, err)
					return
				}
				if *identity != *baseline[ns] {
					errCh <- fmt.Errorf("concurrent identity changed for %s: %+v != %+v", ns, identity, baseline[ns])
					return
				}
				group := fmt.Sprint(identity.GID)
				if ns == "team-0" && i%3 == 0 {
					group = "130000"
				}
				plan, err := resolver.ResolveVolumeMountGroup(ctx, ns, group, protocolNFS)
				if err != nil {
					errCh <- fmt.Errorf("ResolveVolumeMountGroup(%q,%q): %w", ns, group, err)
					return
				}
				if plan.UID != identity.UID || plan.GID != identity.GID && !(ns == "team-0" && plan.GID == 130000) {
					errCh <- fmt.Errorf("plan IDs mismatch for %s: %+v identity=%+v", ns, plan, identity)
					return
				}
				if plan.DirectoryMode != "2770" || plan.FileMode != "0660" || !plan.ApplyOwnershipOnCreate {
					errCh <- fmt.Errorf("plan defaults wrong for %s: %+v", ns, plan)
					return
				}
				if i%5 == 0 {
					other := namespaces[(worker+i+1)%len(namespaces)]
					otherIdentity := baseline[other]
					if otherIdentity.GID != identity.GID && other != "team-0" && identity.Namespace != "team-0" {
						if _, err := resolver.ResolveVolumeMountGroup(ctx, ns, fmt.Sprint(otherIdentity.GID), protocolSMB); !errors.Is(err, ErrCrossNamespaceGID) {
							errCh <- fmt.Errorf("cross-namespace GID error = %v, want ErrCrossNamespaceGID", err)
							return
						}
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify all derived identities are still globally unique.
	seenUID := make(map[uint32]string, len(namespaces))
	seenGID := make(map[uint32]string, len(namespaces))
	for _, ns := range namespaces {
		identity := baseline[ns]
		if previous, ok := seenUID[identity.UID]; ok {
			t.Fatalf("UID collision %d between %s and %s", identity.UID, previous, ns)
		}
		if previous, ok := seenGID[identity.GID]; ok {
			t.Fatalf("GID collision %d between %s and %s", identity.GID, previous, ns)
		}
		seenUID[identity.UID] = ns
		seenGID[identity.GID] = ns
	}
}
