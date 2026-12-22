package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type nd3FakeProvisioner struct {
	mu          sync.Mutex
	calls       int32
	err         error
	badAuth     string
	overrideUID uint32
}

func (p *nd3FakeProvisioner) EnsureNamespaceIdentity(ctx context.Context, req CoreIdentityRequest) (*qumulo.Identity, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	atomic.AddInt32(&p.calls, 1)
	p.mu.Lock()
	err := p.err
	badAuth := p.badAuth
	overrideUID := p.overrideUID
	p.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if badAuth != "" {
		return &qumulo.Identity{AuthID: badAuth}, nil
	}
	authID := req.AuthID
	if authID == "" {
		sum := sha256.Sum256([]byte("fake-core-provisioner\x00" + req.ClusterID + "\x00" + req.NamespaceUID))
		n := binary.BigEndian.Uint64(sum[:8]) % 1_000_000_000
		authID = strconv.FormatUint(500_000_000_000+n, 10)
	}
	uid := req.UID
	if overrideUID != 0 {
		uid = overrideUID
	}
	gid := req.GID
	return &qumulo.Identity{
		AuthID: authID,
		Name:   "ns-" + req.Namespace,
		UID:    intPtr(int(uid)),
		GID:    intPtr(int(gid)),
	}, nil
}

func intPtr(v int) *int { return &v }

func nd3FakeAccount(namespace string) string {
	return `EXAMPLE\k8s-` + namespace
}

func nd3FakeGroupName(namespace string) string {
	return `EXAMPLE\k8s-` + namespace + `-group`
}

func nd3FakeSID(kind, namespace string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + namespace))
	n := binary.BigEndian.Uint64(sum[:8]) % 1_000_000_000
	return fmt.Sprintf("S-1-5-21-1111111111-2222222222-3333333333-%d", 1000+n)
}

func nd3NamespaceFromADName(domain, name string) (string, string, bool) {
	short := name
	if idx := strings.LastIndex(name, `\`); idx >= 0 {
		if domain != "" && !strings.EqualFold(name[:idx], domain) {
			return "", "", false
		}
		short = name[idx+1:]
	}
	if !strings.HasPrefix(short, "k8s-") {
		return "", "", false
	}
	rest := strings.TrimPrefix(short, "k8s-")
	if strings.HasSuffix(rest, "-group") {
		return strings.TrimSuffix(rest, "-group"), "group", true
	}
	return rest, "user", true
}

type nd3FakeADVerifier struct{}

func (nd3FakeADVerifier) ResolveIdentitySID(ctx context.Context, domain, name string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	ns, kind, ok := nd3NamespaceFromADName(domain, name)
	if !ok {
		return "", fmt.Errorf("unknown AD identity %q in domain %q", name, domain)
	}
	return nd3FakeSID(kind, ns), nil
}

type nd3MapADVerifier struct {
	values map[string]string
}

func (v nd3MapADVerifier) ResolveIdentitySID(_ context.Context, domain, name string) (string, error) {
	if sid, ok := v.values[strings.ToLower(name)]; ok {
		return sid, nil
	}
	if domain != "" {
		full := domain + `\` + name
		if sid, ok := v.values[strings.ToLower(full)]; ok {
			return sid, nil
		}
	}
	return "", fmt.Errorf("unknown AD identity %q in domain %q", name, domain)
}

func nd3MustResolver(t *testing.T, cfg NamespaceIdentityConfig) *NamespaceIdentityResolver {
	t.Helper()
	if cfg.Registry == nil {
		cfg.Registry = NewMemoryIdentityRegistry()
	}
	if cfg.IdentityProvisioner == nil && !cfg.RequireCoreProvisioner {
		cfg.IdentityProvisioner = &nd3FakeProvisioner{}
	}
	if cfg.ADVerifier == nil {
		cfg.ADVerifier = nd3FakeADVerifier{}
	}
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

func nd3ResolveUID(t *testing.T, r *NamespaceIdentityResolver, namespace, namespaceUID string) *policy.TenantIdentity {
	t.Helper()
	identity, err := r.ResolveNamespaceWithUID(context.Background(), namespace, namespaceUID)
	if err != nil {
		t.Fatalf("ResolveNamespaceWithUID(%q,%q): %v", namespace, namespaceUID, err)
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
		if err := validateCanonicalAuthID(identity.AuthID); err != nil {
			t.Fatalf("%s AuthID %q is not canonical: %v", ns, identity.AuthID, err)
		}
		if strings.HasPrefix(identity.AuthID, "ns:") {
			t.Fatalf("%s AuthID %q is still a namespace label", ns, identity.AuthID)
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
	pinnedGroupSID := "S-1-5-21-1111111111-2222222222-3333333333-1001"
	pinnedUserSID := "S-1-5-21-1111111111-2222222222-3333333333-1002"
	verifier := nd3MapADVerifier{values: map[string]string{
		strings.ToLower(`EXAMPLE\svc-pinned`):       pinnedUserSID,
		strings.ToLower(`EXAMPLE\svc-pinned-group`): pinnedGroupSID,
	}}
	r := nd3MustResolver(t, NamespaceIdentityConfig{
		ADVerifier: verifier,
		Overrides: map[string]NamespaceOverride{
			"pinned": {
				AuthID:                  "700001",
				UID:                     120000,
				GID:                     120500,
				DefaultMode:             "2770",
				AllowedSupplementalGIDs: []uint32{120501, 120501, 130000},
				KerberosPrincipal:       "svc-pinned@EXAMPLE.COM",
				ADDomain:                "EXAMPLE",
				ADAccountName:           `EXAMPLE\svc-pinned`,
				ADUserSID:               pinnedUserSID,
				ADGroupName:             `EXAMPLE\svc-pinned-group`,
				ADGroupSID:              pinnedGroupSID,
			},
		},
	})
	pinned := nd3Resolve(t, r, "pinned")
	if pinned.AuthID != "700001" || pinned.UID != 120000 || pinned.GID != 120500 || pinned.DefaultMode != "2770" {
		t.Fatalf("override not applied: %+v", pinned)
	}
	if pinned.KerberosPrincipal != "svc-pinned@EXAMPLE.COM" ||
		pinned.ADDomain != "EXAMPLE" ||
		pinned.ADAccountName != `EXAMPLE\svc-pinned` ||
		pinned.ADGroupSID != pinnedGroupSID {
		t.Fatalf("AD override not applied: %+v", pinned)
	}
	derived := nd3Resolve(t, r, "other")
	if derived.UID == pinned.UID || derived.GID == pinned.GID {
		t.Fatalf("derived identity collided with override: %+v vs %+v", derived, pinned)
	}

	// AuthID-only override is valid and still derives a non-reserved identity.
	r = nd3MustResolver(t, NamespaceIdentityConfig{
		Overrides: map[string]NamespaceOverride{
			"auth-only": {AuthID: "600001"},
		},
	})
	authOnly := nd3Resolve(t, r, "auth-only")
	if authOnly.AuthID != "600001" || authOnly.UID < DefaultMinAllowedID || authOnly.GID < DefaultMinAllowedID {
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
			name: "override UID max sentinel",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {UID: math.MaxUint32, GID: 100001},
			}},
			want: ErrReservedID,
		},
		{
			name: "override GID max sentinel",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {UID: 100001, GID: math.MaxUint32},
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
				"ns-a": {AuthID: "600001"},
				"ns-b": {AuthID: "600001"},
			}},
			want: nil,
		},
		{
			name: "noncanonical label AuthID",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {AuthID: "ns:ns-a"},
			}},
			want: ErrAuthIDInvalid,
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
			name: "supplemental GID max sentinel",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {AllowedSupplementalGIDs: []uint32{math.MaxUint32}},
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
			name: "range maximum max sentinel",
			cfg:  NamespaceIdentityConfig{BaseUID: 100000, MaxUID: math.MaxUint32, BaseGID: 100000, MaxGID: 150000},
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
			name: "override SID without group name",
			cfg: NamespaceIdentityConfig{Overrides: map[string]NamespaceOverride{
				"ns-a": {ADGroupSID: "S-1-5-21-1111111111-2222222222-3333333333-1001"},
			}},
			want: ErrInvalidExternalIdentity,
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
			Registry:            NewMemoryIdentityRegistry(),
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
		Mapper: &nd3FakeMapper{},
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
	if plan.QumuloIdentity.Name != "" || plan.QumuloIdentity.SID != "" || plan.QumuloIdentity.Domain != "" {
		t.Fatalf("local Qumulo identity mixes AD user/group fields: %+v", plan.QumuloIdentity)
	}
	if plan.NFSSecFlavor != "krb5p" || !strings.Contains(plan.NFSMountOptionString(), "sec=krb5p") {
		t.Fatalf("NFS kerberos options wrong: %v", plan.NFSMountOptions)
	}
	if strings.Contains(plan.NFSMountOptionString(), "sec=sys") {
		t.Fatalf("isolated NFS plan downgraded to AUTH_SYS: %v", plan.NFSMountOptions)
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

	invalid := []string{" ", " 100000", "100000 ", "+100000", "-1", "-100000", "abc", "100000abc", "1.5", "1e5", "0", "000", "999", "", "4294967295", "4294967296", "999999999999999999999999"}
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
		if value == "0" || value == "000" || value == "999" || value == "4294967295" {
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
	validSID := "S-1-5-21-1111111111-2222222222-3333333333-1001"
	if _, err := NewKerberosADMapper(KerberosADMapperConfig{
		Realm: "EXAMPLE.COM", Prefix: "k8s-", Domain: "EXAMPLE", GroupSID: validSID,
	}); !errors.Is(err, ErrInvalidExternalIdentity) {
		t.Fatalf("static GroupSID error = %v, want ErrInvalidExternalIdentity", err)
	}
	mapper, err := NewKerberosADMapper(KerberosADMapperConfig{
		Realm:    "EXAMPLE.COM",
		Prefix:   "k8s-",
		Domain:   "EXAMPLE",
		Verifier: nd3FakeADVerifier{},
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
	if mapping.ADGroupName != `EXAMPLE\k8s-team-alpha-group` {
		t.Fatalf("AD group name = %q", mapping.ADGroupName)
	}
	if mapping.ADGroupSID != nd3FakeSID("group", "team-alpha") || mapping.ADUserSID != nd3FakeSID("user", "team-alpha") {
		t.Fatalf("AD SIDs = group %q user %q", mapping.ADGroupSID, mapping.ADUserSID)
	}
	if mapping.ADGroupSID == mapping.ADUserSID || mapping.ADGroupName == mapping.ADAccountName {
		t.Fatalf("user and group identities are not separate: %+v", mapping)
	}
	if mapping.QumuloIdentity.Domain != "ACTIVE_DIRECTORY" ||
		mapping.QumuloIdentity.Name != `EXAMPLE\k8s-team-alpha` ||
		mapping.QumuloIdentity.SID != "" {
		t.Fatalf("Qumulo AD user identity mixed group SID: %+v", mapping.QumuloIdentity)
	}
	second, err := mapper.MapNamespace(ctx, "team-beta")
	if err != nil {
		t.Fatalf("second MapNamespace: %v", err)
	}
	if second.ADGroupSID == mapping.ADGroupSID || second.ADGroupName == mapping.ADGroupName {
		t.Fatalf("AD mapper reused group trustee across namespaces: %+v vs %+v", second, mapping)
	}

	// Mapping fields flow through the resolver into krb5p and SMB options.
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
	if plan.QumuloIdentity.AuthID != identity.AuthID || plan.QumuloIdentity.Name != "" || plan.QumuloIdentity.SID != "" {
		t.Fatalf("plan local Qumulo identity wrong: %+v", plan.QumuloIdentity)
	}
	if plan.ADUser.Name != `EXAMPLE\k8s-team-alpha` || plan.ADUser.SID != mapping.ADUserSID ||
		plan.ADGroup.Name != mapping.ADGroupName || plan.ADGroup.SID != mapping.ADGroupSID ||
		plan.SMBTrustee != plan.ADGroup {
		t.Fatalf("plan AD user/group identities wrong: user=%+v group=%+v trustee=%+v", plan.ADUser, plan.ADGroup, plan.SMBTrustee)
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
		{Realm: "", Prefix: "k8s-", Domain: "EXAMPLE"},
		{Realm: "EXAMPLE.COM", Prefix: "bad prefix", Domain: "EXAMPLE"},
		{Realm: "EXAMPLE.COM", Prefix: "k8s/", Domain: "EXAMPLE"},
		{Realm: "EXAMPLE.COM", Prefix: "k8s-", Domain: ""},
		{Realm: "EXAMPLE.COM", Prefix: "k8s-", Domain: `EX\AMPLE`},
		{Realm: "EXAMPLE.COM", Prefix: "k8s-", Domain: "EXAMPLE", GroupSID: "S-1-5-21-bad"},
		{Realm: "EXAMPLE.COM", Prefix: "k8s-", Domain: "EXAMPLE", GroupSID: validSID},
	}
	for i, cfg := range badMapperConfigs {
		if _, err := NewKerberosADMapper(cfg); err == nil {
			t.Fatalf("bad mapper config %d accepted: %+v", i, cfg)
		}
	}
}

// nd3FakeMapper returns a distinct valid AD user/group mapping per namespace.
type nd3FakeMapper struct {
	mu          sync.Mutex
	calls       int32
	delay       time.Duration
	err         error
	nilResult   bool
	emptyResult bool
	mapping     *ExternalIdentityMapping
	fn          func(namespace string) *ExternalIdentityMapping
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
	if m.emptyResult {
		return &ExternalIdentityMapping{Namespace: namespace}, nil
	}
	if m.mapping != nil {
		out := cloneIdentityMapping(m.mapping)
		out.Namespace = namespace
		return out, nil
	}
	if m.fn != nil {
		return m.fn(namespace), nil
	}
	return &ExternalIdentityMapping{
		Namespace:         namespace,
		KerberosPrincipal: "k8s-" + namespace + "@EXAMPLE.COM",
		ADDomain:          "EXAMPLE",
		ADAccountName:     nd3FakeAccount(namespace),
		ADUserSID:         nd3FakeSID("user", namespace),
		ADGroupName:       nd3FakeGroupName(namespace),
		ADGroupSID:        nd3FakeSID("group", namespace),
		QumuloIdentity:    qumulo.Identity{Domain: "ACTIVE_DIRECTORY", Name: nd3FakeAccount(namespace)},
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

	// Required mapper treats nil and non-nil empty mappings as failure.
	empty := NewCachedIdentityMapper(&nd3FakeMapper{nilResult: true}, time.Minute, true)
	if _, err := empty.MapNamespace(ctx, "team-a"); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("required nil mapping error = %v, want ErrIdentityMappingFailed", err)
	}
	emptyNonNil := NewCachedIdentityMapper(&nd3FakeMapper{emptyResult: true}, time.Minute, true)
	if _, err := emptyNonNil.MapNamespace(ctx, "team-a"); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("required non-nil empty mapping error = %v, want ErrIdentityMappingFailed", err)
	}
	emptyOptional := NewCachedIdentityMapper(&nd3FakeMapper{emptyResult: true}, time.Minute, false)
	if got, err := emptyOptional.MapNamespace(ctx, "team-a"); got != nil || err != nil {
		t.Fatalf("optional empty mapping = %+v, %v, want nil,nil", got, err)
	}
	nilInner := NewCachedIdentityMapper(nil, time.Minute, true)
	if _, err := nilInner.MapNamespace(ctx, "team-a"); !errors.Is(err, ErrIdentityMappingFailed) {
		t.Fatalf("nil inner mapper error = %v, want ErrIdentityMappingFailed", err)
	}

	// Resolver integration fails closed when required mapper errors, and an
	// optional mapper outage cannot downgrade isolated NFS to sec=sys.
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
	if _, err := optionalResolver.ResolveVolumeMountGroup(ctx, "team-a", "", protocolNFS); !errors.Is(err, ErrNFSKerberosRequired) {
		t.Fatalf("optional mapper NFS fallback error = %v, want ErrNFSKerberosRequired", err)
	}
	plan, err := optionalResolver.ResolveVolumeMountGroup(ctx, "team-a", "", protocolSMB)
	if err != nil {
		t.Fatalf("optional mapper SMB fallback failed: %v", err)
	}
	if plan.TenantIdentity.KerberosPrincipal != "" || plan.NFSSecFlavor != "" || strings.Contains(plan.NFSMountOptionString(), "sec=sys") {
		t.Fatalf("optional mapper fallback had insecure NFS identity: plan=%+v", plan)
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

// --- Dedicated Tier-2 review regression tests ---

func TestDurableRegistryOrderIndependentAcrossRestartsAndReplicas(t *testing.T) {
	ctx := context.Background()
	registryPath := t.TempDir() + "/identity/registry.json"
	registry, err := NewFileIdentityRegistry(registryPath)
	if err != nil {
		t.Fatalf("NewFileIdentityRegistry: %v", err)
	}
	cfg := NamespaceIdentityConfig{
		ClusterID: "cluster-a",
		Registry:  registry,
		BaseUID:   1000,
		MaxUID:    1002,
		BaseGID:   2000,
		MaxGID:    2002,
	}
	replica1 := nd3MustResolver(t, cfg)
	replica2 := nd3MustResolver(t, cfg)

	// Different replica/order must resolve to the same durable allocations.
	a1 := nd3ResolveUID(t, replica1, "tenant-a", "uid-a")
	b1 := nd3ResolveUID(t, replica1, "tenant-b", "uid-b")
	b2 := nd3ResolveUID(t, replica2, "tenant-b", "uid-b")
	a2 := nd3ResolveUID(t, replica2, "tenant-a", "uid-a")
	if *a1 != *a2 || *b1 != *b2 {
		t.Fatalf("replica order changed allocation: a1=%+v a2=%+v b1=%+v b2=%+v", a1, a2, b1, b2)
	}
	if a1.UID == b1.UID || a1.GID == b1.GID || a1.AuthID == b1.AuthID {
		t.Fatalf("tenants collided: a=%+v b=%+v", a1, b1)
	}

	// Simulate controller restart with a fresh registry handle over the same
	// durable file and a fresh resolver.
	restartedRegistry, err := NewFileIdentityRegistry(registryPath)
	if err != nil {
		t.Fatalf("restart NewFileIdentityRegistry: %v", err)
	}
	restarted := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID: "cluster-a",
		Registry:  restartedRegistry,
		BaseUID:   1000,
		MaxUID:    1002,
		BaseGID:   2000,
		MaxGID:    2002,
	})
	if got := nd3ResolveUID(t, restarted, "tenant-b", "uid-b"); *got != *b1 {
		t.Fatalf("restart changed tenant-b: %+v != %+v", got, b1)
	}
	if got := nd3ResolveUID(t, restarted, "tenant-a", "uid-a"); *got != *a1 {
		t.Fatalf("restart changed tenant-a: %+v != %+v", got, a1)
	}

	// A recreated namespace with the same name but a new Kubernetes UID must
	// never inherit the old identity while the old one is retired/reserved.
	if err := replica1.RetireNamespace(ctx, "uid-a"); err != nil {
		t.Fatalf("RetireNamespace: %v", err)
	}
	if _, err := replica1.ResolveNamespaceWithUID(ctx, "tenant-a", "uid-a"); !errors.Is(err, ErrNamespaceRetired) {
		t.Fatalf("retired UID resolution error = %v, want ErrNamespaceRetired", err)
	}
	if err := replica1.ReclaimNamespace(ctx, "uid-a"); err != nil {
		t.Fatalf("ReclaimNamespace after retire: %v", err)
	}
	recreated := nd3ResolveUID(t, replica1, "tenant-a", "uid-a-new")
	if recreated.UID == a1.UID || recreated.GID == a1.GID || recreated.AuthID == a1.AuthID {
		t.Fatalf("recreated namespace inherited old IDs: new=%+v old=%+v", recreated, a1)
	}
	// Cluster scoping: a different cluster sharing the registry file has its
	// own reservation keyspace.
	otherCluster := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID: "cluster-b",
		Registry:  registry,
		BaseUID:   1000,
		MaxUID:    1002,
		BaseGID:   2000,
		MaxGID:    2002,
	})
	if got := nd3ResolveUID(t, otherCluster, "tenant-a", "uid-a"); got.UID == b1.UID || got.GID == b1.GID {
		t.Fatalf("cluster scoping collided: %+v", got)
	}
}

func TestRetiredIDsRemainReservedUntilReclaim(t *testing.T) {
	ctx := context.Background()
	registry := NewMemoryIdentityRegistry()
	cfg := NamespaceIdentityConfig{
		ClusterID: "cluster-retire",
		Registry:  registry,
		BaseUID:   1000,
		MaxUID:    1000,
		BaseGID:   2000,
		MaxGID:    2000,
	}
	r := nd3MustResolver(t, cfg)
	old := nd3ResolveUID(t, r, "tenant-x", "uid-old")
	if err := r.RetireNamespace(ctx, "uid-old"); err != nil {
		t.Fatalf("RetireNamespace: %v", err)
	}
	// Retired IDs remain reserved: no new namespace can take 1000/2000 while
	// the retired record is still present.
	if _, err := r.ResolveNamespaceWithUID(ctx, "tenant-y", "uid-new"); !errors.Is(err, ErrIdentityRangeExhausted) {
		t.Fatalf("new allocation error = %v, want ErrIdentityRangeExhausted while retired IDs are reserved", err)
	}
	if err := r.ReclaimNamespace(ctx, "uid-old"); err != nil {
		t.Fatalf("ReclaimNamespace: %v", err)
	}
	fresh := nd3ResolveUID(t, r, "tenant-y", "uid-new")
	if fresh.UID != old.UID || fresh.GID != old.GID {
		t.Fatalf("reclaimed range not reusable: fresh=%+v old=%+v", fresh, old)
	}
	if fresh.AuthID == old.AuthID {
		t.Fatalf("reclaimed AuthID was not released: %+v", fresh)
	}
}

func TestSupplementalGIDReservationAndSharedPolicy(t *testing.T) {
	ctx := context.Background()
	registry := NewMemoryIdentityRegistry()
	cfg := NamespaceIdentityConfig{
		ClusterID: "cluster-gid",
		Registry:  registry,
		BaseUID:   1000,
		MaxUID:    1003,
		BaseGID:   130000,
		MaxGID:    130010,
		Overrides: map[string]NamespaceOverride{
			"tenant-a": {AllowedSupplementalGIDs: []uint32{130001}},
			"tenant-c": {AllowedSupplementalGIDs: []uint32{130001}},
		},
		SharedGroups: []SharedGroupPolicy{
			{GID: 130001, Namespaces: []string{"tenant-a", "tenant-c"}},
		},
	}
	r := nd3MustResolver(t, cfg)
	// Derived primary allocations must skip a supplemental GID configured for
	// another namespace even before that namespace is first resolved.
	derivedFirst := nd3ResolveUID(t, r, "tenant-b", "uid-b")
	if derivedFirst.GID == 130001 {
		t.Fatalf("derived primary GID took pre-reserved supplemental GID 130001: %+v", derivedFirst)
	}
	tenantA := nd3ResolveUID(t, r, "tenant-a", "uid-a")
	if tenantA.GID == 130001 {
		t.Fatalf("primary GID collided with own supplemental GID: %+v", tenantA)
	}
	derivedSecond := nd3ResolveUID(t, r, "tenant-d", "uid-d")
	if derivedSecond.GID == 130001 {
		t.Fatalf("tenant-d derived primary GID took reserved supplemental GID 130001: %+v", derivedSecond)
	}
	// Explicitly shared policy authorizes both listed namespaces to request it.
	for _, ns := range []string{"tenant-a", "tenant-c"} {
		plan, err := r.ResolveVolumeMountGroupWithUID(ctx, ns, "uid-"+strings.TrimPrefix(ns, "tenant-"), "130001", protocolSMB)
		if err != nil {
			t.Fatalf("shared supplemental GID for %s rejected: %v", ns, err)
		}
		if plan.GID != 130001 {
			t.Fatalf("%s plan GID = %d, want 130001", ns, plan.GID)
		}
	}

	// Without shared policy, another namespace's supplemental GID cannot be
	// reserved, regardless of allocation order.
	noPolicyRegistry := NewMemoryIdentityRegistry()
	noPolicyOwner := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID: "cluster-gid-nopolicy",
		Registry:  noPolicyRegistry,
		BaseUID:   1000,
		MaxUID:    1003,
		BaseGID:   130000,
		MaxGID:    130003,
		Overrides: map[string]NamespaceOverride{
			"owner": {UID: 1000, GID: 130000},
		},
	})
	nd3ResolveUID(t, noPolicyOwner, "owner", "uid-owner")
	noPolicyOther := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID: "cluster-gid-nopolicy",
		Registry:  noPolicyRegistry,
		BaseUID:   1000,
		MaxUID:    1003,
		BaseGID:   130000,
		MaxGID:    130003,
		Overrides: map[string]NamespaceOverride{
			"other": {AllowedSupplementalGIDs: []uint32{130000}},
		},
	})
	if _, err := noPolicyOther.ResolveNamespaceWithUID(ctx, "other", "uid-other"); !errors.Is(err, ErrCrossNamespaceGID) {
		t.Fatalf("other-tenant supplemental GID error = %v, want ErrCrossNamespaceGID", err)
	}

	// Reserving supplemental first must make a later override for that primary
	// GID fail rather than overlap silently.
	reverseRegistry := NewMemoryIdentityRegistry()
	holder := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID: "cluster-gid-reverse",
		Registry:  reverseRegistry,
		BaseUID:   1000,
		MaxUID:    1003,
		BaseGID:   130000,
		MaxGID:    130003,
		Overrides: map[string]NamespaceOverride{
			"holder": {UID: 1000, GID: 130000, AllowedSupplementalGIDs: []uint32{130002}},
		},
	})
	nd3ResolveUID(t, holder, "holder", "uid-holder")
	intruder := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID: "cluster-gid-reverse",
		Registry:  reverseRegistry,
		BaseUID:   1000,
		MaxUID:    1003,
		BaseGID:   130000,
		MaxGID:    130003,
		Overrides: map[string]NamespaceOverride{
			"intruder": {UID: 1001, GID: 130002},
		},
	})
	if _, err := intruder.ResolveNamespaceWithUID(ctx, "intruder", "uid-intruder"); !errors.Is(err, ErrCrossNamespaceGID) {
		t.Fatalf("override overlap with reserved supplemental GID error = %v, want ErrCrossNamespaceGID", err)
	}
}

func TestADMapperDistinctVerifiedTrustees(t *testing.T) {
	ctx := context.Background()
	// A constant verifier forces the same SID for every namespace; the mapper
	// must reject the duplicate rather than share one ACL trustee.
	const sharedGroupSID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
	mapper, err := NewKerberosADMapper(KerberosADMapperConfig{
		Realm:  "EXAMPLE.COM",
		Prefix: "k8s-",
		Domain: "EXAMPLE",
		Verifier: nd3FuncADVerifier(func(_ context.Context, _ string, name string) (string, error) {
			if strings.HasSuffix(name, "-group") {
				return sharedGroupSID, nil
			}
			return nd3FakeSID("user", name), nil
		}),
	})
	if err != nil {
		t.Fatalf("NewKerberosADMapper: %v", err)
	}
	if _, err := mapper.MapNamespace(ctx, "team-one"); err != nil {
		t.Fatalf("first MapNamespace: %v", err)
	}
	if _, err := mapper.MapNamespace(ctx, "team-two"); !errors.Is(err, ErrADTrusteeConflict) {
		t.Fatalf("duplicate AD trustee error = %v, want ErrADTrusteeConflict", err)
	}

	// Resolver-level verification rejects a mapping whose declared SID does not
	// match the name resolution.
	mismatch := nd3MustResolver(t, NamespaceIdentityConfig{
		ADVerifier: nd3ConstADVerifier{sid: "S-1-5-21-1111111111-2222222222-3333333333-5555"},
		Mapper:     &nd3FakeMapper{},
	})
	if _, err := mismatch.ResolveNamespaceWithUID(ctx, "team-a", "uid-a"); !errors.Is(err, ErrInvalidExternalIdentity) {
		t.Fatalf("SID mismatch error = %v, want ErrInvalidExternalIdentity", err)
	}

	// Resolver-level duplicate trustee across namespaces (mapper reuses group
	// SID intentionally) is rejected even without a stateful mapper.
	reuse := &nd3FakeMapper{fn: func(namespace string) *ExternalIdentityMapping {
		return &ExternalIdentityMapping{
			Namespace:         namespace,
			KerberosPrincipal: "shared@EXAMPLE.COM",
			ADDomain:          "EXAMPLE",
			ADAccountName:     nd3FakeAccount(namespace),
			ADUserSID:         nd3FakeSID("user", namespace),
			ADGroupName:       `EXAMPLE\shared-group`,
			ADGroupSID:        "S-1-5-21-1111111111-2222222222-3333333333-2001",
		}
	}}
	sharedVerifier := nd3FuncADVerifier(func(_ context.Context, _ string, name string) (string, error) {
		if strings.EqualFold(name, `EXAMPLE\shared-group`) {
			return "S-1-5-21-1111111111-2222222222-3333333333-2001", nil
		}
		ns, _, ok := nd3NamespaceFromADName("EXAMPLE", name)
		if !ok {
			return "", fmt.Errorf("unknown AD name %q", name)
		}
		return nd3FakeSID("user", ns), nil
	})
	dupResolver := nd3MustResolver(t, NamespaceIdentityConfig{
		ADVerifier: sharedVerifier,
		Mapper:     reuse,
	})
	nd3ResolveUID(t, dupResolver, "team-a", "uid-a")
	if _, err := dupResolver.ResolveNamespaceWithUID(ctx, "team-b", "uid-b"); !errors.Is(err, ErrADTrusteeConflict) {
		t.Fatalf("resolver duplicate AD trustee error = %v, want ErrADTrusteeConflict", err)
	}

	// Explicit shared policy authorizes the shared trustee.
	shared := nd3MustResolver(t, NamespaceIdentityConfig{
		ADVerifier: sharedVerifier,
		SharedADTrustees: []SharedADTrusteePolicy{{
			Domain:        "EXAMPLE",
			Name:          `shared-group`,
			SID:           "S-1-5-21-1111111111-2222222222-3333333333-2001",
			NamespaceUIDs: []string{"uid-a2", "uid-b2"},
		}},
		Mapper: reuse,
	})
	nd3ResolveUID(t, shared, "team-a2", "uid-a2")
	nd3ResolveUID(t, shared, "team-b2", "uid-b2")
}

type nd3ConstADVerifier struct {
	sid string
}

func (v nd3ConstADVerifier) ResolveIdentitySID(context.Context, string, string) (string, error) {
	return v.sid, nil
}

type nd3FuncADVerifier func(context.Context, string, string) (string, error)

func (f nd3FuncADVerifier) ResolveIdentitySID(ctx context.Context, domain, name string) (string, error) {
	return f(ctx, domain, name)
}

func TestNFSRequiresKerberosAndAUTH_SYSAdmission(t *testing.T) {
	ctx := context.Background()
	plain := nd3MustResolver(t, NamespaceIdentityConfig{})
	if _, err := plain.ResolveVolumeMountGroup(ctx, "plain-ns", "", protocolNFS); !errors.Is(err, ErrNFSKerberosRequired) {
		t.Fatalf("NFS without principal error = %v, want ErrNFSKerberosRequired", err)
	}
	// Explicitly enabled AUTH_SYS requires namespace allowlist + trusted client
	// segregation.
	if _, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{AllowAuthSys: true}); !errors.Is(err, ErrInsecureNFSIdentity) {
		t.Fatalf("AUTH_SYS without allowlist error = %v, want ErrInsecureNFSIdentity", err)
	}
	if _, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{
		AllowAuthSys:          true,
		AuthSysNamespaces:     []string{"legacy-ns"},
		AuthSysTrustedClients: []string{"0.0.0.0/0"},
	}); !errors.Is(err, ErrInsecureNFSIdentity) {
		t.Fatalf("AUTH_SYS world client error = %v, want ErrInsecureNFSIdentity", err)
	}
	authSys := nd3MustResolver(t, NamespaceIdentityConfig{
		AllowAuthSys:          true,
		AuthSysNamespaces:     []string{"legacy-ns"},
		AuthSysTrustedClients: []string{"192.0.2.10", "198.51.100.0/24"},
		Overrides: map[string]NamespaceOverride{
			"legacy-ns": {AllowedSupplementalGIDs: []uint32{130000}},
		},
	})
	plan, err := authSys.ResolveVolumeMountGroupWithUID(ctx, "legacy-ns", "uid-legacy", "", protocolNFS)
	if err != nil {
		t.Fatalf("authorized AUTH_SYS plan: %v", err)
	}
	if plan.NFSSecFlavor != "sys" || !plan.AuthSysAuthorized || len(plan.AuthSysTrustedClients) == 0 {
		t.Fatalf("AUTH_SYS plan not explicitly authorized: %+v", plan)
	}
	// Even an authorized AUTH_SYS namespace may not use a shared supplemental
	// GID.
	if _, err := authSys.ResolveVolumeMountGroupWithUID(ctx, "legacy-ns", "uid-legacy", "130000", protocolNFS); !errors.Is(err, ErrInsecureNFSIdentity) {
		t.Fatalf("AUTH_SYS supplemental GID error = %v, want ErrInsecureNFSIdentity", err)
	}
	// Another namespace cannot use AUTH_SYS or spoof the UID.
	if _, err := authSys.ResolveVolumeMountGroup(ctx, "other-ns", "", protocolNFS); !errors.Is(err, ErrNFSKerberosRequired) {
		t.Fatalf("non-allowlisted AUTH_SYS error = %v, want ErrNFSKerberosRequired", err)
	}
	// Trusted client segregation and namespace UID restrictions at admission.
	if err := authSys.AdmitAuthSysWorkload(ctx, AuthSysWorkloadRequest{
		Namespace: "legacy-ns", NamespaceUID: "uid-legacy", ClientAddress: "192.0.2.10",
	}); err != nil {
		t.Fatalf("trusted client admission failed: %v", err)
	}
	if err := authSys.AdmitAuthSysWorkload(ctx, AuthSysWorkloadRequest{
		Namespace: "legacy-ns", ClientAddress: "203.0.113.5",
	}); !errors.Is(err, ErrInsecureNFSIdentity) {
		t.Fatalf("untrusted client admission error = %v, want ErrInsecureNFSIdentity", err)
	}
	if err := authSys.AdmitAuthSysWorkload(ctx, AuthSysWorkloadRequest{
		Namespace: "other-ns", ClientAddress: "192.0.2.10",
	}); !errors.Is(err, ErrInsecureNFSIdentity) {
		t.Fatalf("wrong namespace admission error = %v, want ErrInsecureNFSIdentity", err)
	}
	if err := authSys.AdmitAuthSysWorkload(ctx, AuthSysWorkloadRequest{
		Namespace: "legacy-ns", NamespaceUID: "uid-legacy", ClientAddress: "192.0.2.10",
		VolumeMountGroup: "130000",
	}); !errors.Is(err, ErrInsecureNFSIdentity) {
		t.Fatalf("supplemental GID admission error = %v, want ErrInsecureNFSIdentity", err)
	}
	// An authorized krb5p plan must verify server-side AUTH_SYS rejection.
	verifierErr := errors.New("export still permits AUTH_SYS")
	verifying := nd3MustResolver(t, NamespaceIdentityConfig{
		Mapper: &nd3FakeMapper{},
		NFSIsolationVerifier: nd3FuncIsolationVerifier(func(context.Context, string, string) error {
			return verifierErr
		}),
	})
	if _, err := verifying.ResolveVolumeMountGroup(ctx, "team-a", "", protocolNFS); !errors.Is(err, ErrNFSKerberosRequired) {
		t.Fatalf("NFS export verifier error = %v, want ErrNFSKerberosRequired", err)
	}
}

type nd3FuncIsolationVerifier func(context.Context, string, string) error

func (f nd3FuncIsolationVerifier) VerifyNFSRejectsAuthSys(ctx context.Context, namespace, uid string) error {
	return f(ctx, namespace, uid)
}

func TestCanonicalAuthIDProvisioningAndPersistence(t *testing.T) {
	ctx := context.Background()
	// Without a provisioner, generated AuthIDs still must be canonical decimal
	// IDs (never the ns:<namespace> label) and must persist in the registry.
	registry := NewMemoryIdentityRegistry()
	raw, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{
		ClusterID: "cluster-auth",
		Registry:  registry,
	})
	if err != nil {
		t.Fatalf("NewNamespaceIdentityResolver: %v", err)
	}
	identity, err := raw.ResolveNamespaceWithUID(ctx, "team-a", "uid-a")
	if err != nil {
		t.Fatalf("ResolveNamespaceWithUID: %v", err)
	}
	if err := validateCanonicalAuthID(identity.AuthID); err != nil {
		t.Fatalf("generated AuthID %q not canonical: %v", identity.AuthID, err)
	}
	if strings.HasPrefix(identity.AuthID, "ns:") || identity.AuthID == "ns:team-a" {
		t.Fatalf("generated AuthID is still a namespace label: %q", identity.AuthID)
	}
	again, err := raw.ResolveNamespaceWithUID(ctx, "team-a", "uid-a")
	if err != nil || again.AuthID != identity.AuthID {
		t.Fatalf("AuthID not persisted: first=%q again=%+v err=%v", identity.AuthID, again, err)
	}

	// A Core provisioner returns the real canonical AuthID; it must be
	// verified against UID/GID/AuthID and persisted across a restart.
	provisioner := &nd3FakeProvisioner{}
	sharedRegistry := NewMemoryIdentityRegistry()
	cfg := NamespaceIdentityConfig{
		ClusterID:           "cluster-auth-provisioned",
		Registry:            sharedRegistry,
		IdentityProvisioner: provisioner,
	}
	r := nd3MustResolver(t, cfg)
	provisioned := nd3ResolveUID(t, r, "team-b", "uid-b")
	if got := atomic.LoadInt32(&provisioner.calls); got != 1 {
		t.Fatalf("provisioner calls = %d, want 1", got)
	}
	plan, err := r.ResolveVolumeMountGroupWithUID(ctx, "team-b", "uid-b", "", protocolSMB)
	if err != nil {
		t.Fatalf("ResolveVolumeMountGroupWithUID: %v", err)
	}
	if !plan.AuthIDProvisioned || plan.QumuloIdentity.AuthID != provisioned.AuthID {
		t.Fatalf("plan did not carry provisioned canonical AuthID: %+v", plan)
	}
	restarted := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID:           "cluster-auth-provisioned",
		Registry:            sharedRegistry,
		IdentityProvisioner: provisioner,
	})
	persisted := nd3ResolveUID(t, restarted, "team-b", "uid-b")
	if persisted.AuthID != provisioned.AuthID {
		t.Fatalf("restart changed canonical AuthID: %q != %q", persisted.AuthID, provisioned.AuthID)
	}
	if got := atomic.LoadInt32(&provisioner.calls); got != 1 {
		t.Fatalf("restart re-provisioned persisted identity: calls=%d", got)
	}

	// A provisioner returning a label AuthID fails closed with no leaked IDs.
	badRegistry := NewMemoryIdentityRegistry()
	bad := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID:           "cluster-auth-bad",
		Registry:            badRegistry,
		IdentityProvisioner: &nd3FakeProvisioner{badAuth: "ns:team-bad"},
	})
	if _, err := bad.ResolveNamespaceWithUID(ctx, "team-bad", "uid-bad"); !errors.Is(err, ErrAuthIDUnavailable) {
		t.Fatalf("bad AuthID error = %v, want ErrAuthIDUnavailable", err)
	}
	if err := badRegistry.Transact(ctx, "cluster-auth-bad", func(tx NamespaceIdentityTx) error {
		if len(tx.List()) != 0 {
			t.Fatalf("failed provisioning leaked registry records: %+v", tx.List())
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect bad registry: %v", err)
	}
	// A provisioner returning a mismatched UID also fails closed and rolls back.
	wrongUID := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID:           "cluster-auth-uid",
		Registry:            NewMemoryIdentityRegistry(),
		IdentityProvisioner: &nd3FakeProvisioner{overrideUID: 9999},
	})
	if _, err := wrongUID.ResolveNamespaceWithUID(ctx, "team-c", "uid-c"); !errors.Is(err, ErrAuthIDUnavailable) {
		t.Fatalf("UID mismatch error = %v, want ErrAuthIDUnavailable", err)
	}

	// A mapper-declared POSIX owner must agree with the canonical allocated
	// identity; mismatch fails before anything is committed.
	badPosRegistry := NewMemoryIdentityRegistry()
	badPos := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID: "cluster-auth-pos",
		Registry:  badPosRegistry,
		Mapper: &nd3FakeMapper{fn: func(namespace string) *ExternalIdentityMapping {
			uid := 424242
			return &ExternalIdentityMapping{
				Namespace:         namespace,
				KerberosPrincipal: "k8s-" + namespace + "@EXAMPLE.COM",
				ADDomain:          "EXAMPLE",
				ADAccountName:     nd3FakeAccount(namespace),
				ADUserSID:         nd3FakeSID("user", namespace),
				ADGroupName:       nd3FakeGroupName(namespace),
				ADGroupSID:        nd3FakeSID("group", namespace),
				QumuloIdentity:    qumulo.Identity{Domain: "ACTIVE_DIRECTORY", Name: nd3FakeAccount(namespace), UID: &uid},
			}
		}},
	})
	if _, err := badPos.ResolveNamespaceWithUID(ctx, "team-pos", "uid-pos"); !errors.Is(err, ErrInvalidExternalIdentity) {
		t.Fatalf("POSIX mapping mismatch error = %v, want ErrInvalidExternalIdentity", err)
	}
	if err := badPosRegistry.Transact(ctx, "cluster-auth-pos", func(tx NamespaceIdentityTx) error {
		if len(tx.List()) != 0 {
			t.Fatalf("POSIX mismatch leaked registry records: %+v", tx.List())
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect POSIX registry: %v", err)
	}
}

func TestCachedIdentityMapperDoesNotOverwriteNewerMapping(t *testing.T) {
	ctx := context.Background()
	// First call is slow and returns an old AD trustee; after invalidation the
	// second call returns the new trustee quickly. The old result must never
	// overwrite the new mapping in cache.
	oldMapping := &ExternalIdentityMapping{
		KerberosPrincipal: "old@EXAMPLE.COM",
		ADDomain:          "EXAMPLE",
		ADAccountName:     `EXAMPLE\old-user`,
		ADUserSID:         "S-1-5-21-1111111111-2222222222-3333333333-3000",
		ADGroupName:       `EXAMPLE\old-group`,
		ADGroupSID:        "S-1-5-21-1111111111-2222222222-3333333333-3001",
	}
	newMapping := &ExternalIdentityMapping{
		KerberosPrincipal: "new@EXAMPLE.COM",
		ADDomain:          "EXAMPLE",
		ADAccountName:     `EXAMPLE\new-user`,
		ADUserSID:         "S-1-5-21-1111111111-2222222222-3333333333-4000",
		ADGroupName:       `EXAMPLE\new-group`,
		ADGroupSID:        "S-1-5-21-1111111111-2222222222-3333333333-4001",
	}
	mapper := &nd3SequencedMapper{
		first:   oldMapping,
		second:  newMapping,
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	cached := NewCachedIdentityMapper(mapper, time.Minute, true)

	oldCh := make(chan *ExternalIdentityMapping, 1)
	oldErrCh := make(chan error, 1)
	go func() {
		m, err := cached.MapNamespaceUID(ctx, "team-race", "uid-race")
		oldCh <- m
		oldErrCh <- err
	}()
	select {
	case <-mapper.started:
	case <-time.After(2 * time.Second):
		t.Fatal("old lookup did not start")
	}
	cached.InvalidateNamespaceUID("team-race", "uid-race")
	newGot, err := cached.MapNamespaceUID(ctx, "team-race", "uid-race")
	if err != nil {
		t.Fatalf("new lookup: %v", err)
	}
	if newGot.ADGroupSID != newMapping.ADGroupSID {
		t.Fatalf("new lookup returned %+v", newGot)
	}
	close(mapper.release)
	gotOld := <-oldCh
	if err := <-oldErrCh; err != nil {
		// A stale leader retries and returns the authoritative new mapping.
		t.Fatalf("stale leader error: %v", err)
	}
	if gotOld == nil || gotOld.ADGroupSID != newMapping.ADGroupSID {
		t.Fatalf("stale leader returned old mapping instead of newer revision: %+v", gotOld)
	}
	cachedGot, err := cached.MapNamespaceUID(ctx, "team-race", "uid-race")
	if err != nil {
		t.Fatalf("cached get: %v", err)
	}
	if cachedGot.ADGroupSID != newMapping.ADGroupSID {
		t.Fatalf("late old lookup overwrote newer mapping: %+v", cachedGot)
	}
}

type nd3SequencedMapper struct {
	mu      sync.Mutex
	calls   int32
	first   *ExternalIdentityMapping
	second  *ExternalIdentityMapping
	started chan struct{}
	release chan struct{}
}

func (m *nd3SequencedMapper) MapNamespace(ctx context.Context, namespace string) (*ExternalIdentityMapping, error) {
	call := atomic.AddInt32(&m.calls, 1)
	m.mu.Lock()
	first, second := m.first, m.second
	m.mu.Unlock()
	if call == 1 {
		close(m.started)
		select {
		case <-m.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		out := cloneIdentityMapping(first)
		out.Namespace = namespace
		return out, nil
	}
	out := cloneIdentityMapping(second)
	out.Namespace = namespace
	return out, nil
}

func TestCachedIdentityMapperCoalescesLookups(t *testing.T) {
	ctx := context.Background()
	fake := &nd3FakeMapper{delay: 25 * time.Millisecond}
	cached := NewCachedIdentityMapper(fake, time.Minute, true)
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := cached.MapNamespaceUID(ctx, "team-single", "uid-single"); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&fake.calls); got != 1 {
		t.Fatalf("coalesced mapper calls = %d, want 1", got)
	}
}

func TestFailedAllocationDoesNotLeakIDs(t *testing.T) {
	ctx := context.Background()
	// GID range exhausted after UID candidate selection: the UID must not be
	// consumed by the failed attempt.
	registry := NewMemoryIdentityRegistry()
	r := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID: "cluster-leak-gid",
		Registry:  registry,
		BaseUID:   5000,
		MaxUID:    5001,
		BaseGID:   6000,
		MaxGID:    6000,
	})
	first := nd3ResolveUID(t, r, "first", "uid-first")
	if _, err := r.ResolveNamespaceWithUID(ctx, "second", "uid-second"); !errors.Is(err, ErrIdentityRangeExhausted) {
		t.Fatalf("GID exhausted error = %v, want ErrIdentityRangeExhausted", err)
	}
	if err := registry.Transact(ctx, "cluster-leak-gid", func(tx NamespaceIdentityTx) error {
		if recs := tx.List(); len(recs) != 1 || recs[0].UID != first.UID {
			t.Fatalf("failed allocation leaked records: %+v", recs)
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect registry: %v", err)
	}
	if len(r.usedUID) != 1 || len(r.usedGID) != 1 {
		t.Fatalf("local maps leaked after failed allocation: uid=%v gid=%v", r.usedUID, r.usedGID)
	}
	if err := r.RetireNamespace(ctx, "uid-first"); err != nil {
		t.Fatalf("RetireNamespace: %v", err)
	}
	if err := r.ReclaimNamespace(ctx, "uid-first"); err != nil {
		t.Fatalf("ReclaimNamespace: %v", err)
	}
	retry, err := r.ResolveNamespaceWithUID(ctx, "second", "uid-second")
	if err != nil {
		t.Fatalf("retry after reclaim: %v", err)
	}
	if retry.UID < 5000 || retry.UID > 5001 || retry.GID != 6000 {
		t.Fatalf("retry allocation = %+v, want reclaimed range IDs", retry)
	}

	// Provisioning failure after ID selection leaves both UID and GID free.
	provRegistry := NewMemoryIdentityRegistry()
	boolFail := true
	prov := &nd3ToggleProvisioner{fail: &boolFail}
	failing := nd3MustResolver(t, NamespaceIdentityConfig{
		ClusterID:           "cluster-leak-prov",
		Registry:            provRegistry,
		BaseUID:             7000,
		MaxUID:              7001,
		BaseGID:             8000,
		MaxGID:              8001,
		IdentityProvisioner: prov,
	})
	if _, err := failing.ResolveNamespaceWithUID(ctx, "bad", "uid-bad"); !errors.Is(err, ErrAuthIDUnavailable) {
		t.Fatalf("provisioning failure error = %v, want ErrAuthIDUnavailable", err)
	}
	boolFail = false
	// Both UID and GID slots must still be available for two namespaces.
	one := nd3ResolveUID(t, failing, "one", "uid-one")
	two := nd3ResolveUID(t, failing, "two", "uid-two")
	if one.UID == two.UID || one.GID == two.GID {
		t.Fatalf("failed provisioning leaked IDs: one=%+v two=%+v", one, two)
	}
	if one.UID < 7000 || one.UID > 7001 || one.GID < 8000 || one.GID > 8001 {
		t.Fatalf("unexpected IDs: one=%+v two=%+v", one, two)
	}
}

type nd3ToggleProvisioner struct {
	mu   sync.Mutex
	fail *bool
}

func (p *nd3ToggleProvisioner) EnsureNamespaceIdentity(ctx context.Context, req CoreIdentityRequest) (*qumulo.Identity, error) {
	p.mu.Lock()
	fail := *p.fail
	p.mu.Unlock()
	if fail {
		return nil, errors.New("core provisioning unavailable")
	}
	return (&nd3FakeProvisioner{}).EnsureNamespaceIdentity(ctx, req)
}

func TestMountIdentityPlanBindingAndReplay(t *testing.T) {
	ctx := context.Background()
	registry := NewMemoryIdentityRegistry()
	cfg := NamespaceIdentityConfig{
		ClusterID: "cluster-plan",
		Registry:  registry,
		Mapper:    &nd3FakeMapper{},
	}
	r := nd3MustResolver(t, cfg)
	plan, err := r.ResolveVolumeMountGroupForVolume(ctx, "team-plan", "uid-plan", "qv1:signed-volume", "", protocolNFS)
	if err != nil {
		t.Fatalf("ResolveVolumeMountGroupForVolume: %v", err)
	}
	if plan.NamespaceUID != "uid-plan" || plan.VolumeID != "qv1:signed-volume" ||
		plan.ClusterID != "cluster-plan" || plan.NFSSecFlavor != "krb5p" ||
		plan.QumuloIdentity.AuthID != plan.TenantIdentity.AuthID {
		t.Fatalf("bound plan wrong: %+v", plan)
	}
	if err := r.VerifyMountIdentityPlan(ctx, plan, protocolNFS); err != nil {
		t.Fatalf("valid plan replay rejected: %v", err)
	}

	altered := *plan
	altered.UID++
	if err := r.VerifyMountIdentityPlan(ctx, &altered, protocolNFS); !errors.Is(err, ErrMountPlanMismatch) && !errors.Is(err, ErrReservedID) {
		t.Fatalf("altered UID plan accepted or wrong error: %v", err)
	}
	altered = *plan
	altered.ADGroup.SID = "S-1-5-21-1111111111-2222222222-3333333333-9999"
	if err := r.VerifyMountIdentityPlan(ctx, &altered, protocolNFS); !errors.Is(err, ErrMountPlanMismatch) {
		t.Fatalf("altered AD trustee plan accepted or wrong error: %v", err)
	}
	altered = *plan
	altered.NFSSecFlavor = "sys"
	altered.NFSMountOptions = append([]string(nil), plan.NFSMountOptions...)
	for i, opt := range altered.NFSMountOptions {
		if strings.HasPrefix(opt, "sec=") {
			altered.NFSMountOptions[i] = "sec=sys"
		}
	}
	altered.AuthSysAuthorized = false
	if err := r.VerifyMountIdentityPlan(ctx, &altered, protocolNFS); !errors.Is(err, ErrInsecureNFSIdentity) {
		t.Fatalf("insecure forged plan error = %v, want ErrInsecureNFSIdentity", err)
	}
	altered = *plan
	altered.VolumeID = "qv1:other-volume"
	if err := r.VerifyMountIdentityPlanForVolume(ctx, &altered, "qv1:signed-volume", protocolNFS); !errors.Is(err, ErrMountPlanMismatch) {
		t.Fatalf("wrong bound volume plan accepted or wrong error: %v", err)
	}

	// A different namespace allocating the same signed volume name does not
	// change the original bound plan's verification.
	if _, err := r.ResolveVolumeMountGroupForVolume(ctx, "team-other", "uid-other", "qv1:signed-volume", "", protocolNFS); err != nil {
		t.Fatalf("second namespace allocation: %v", err)
	}
	forged := *plan
	if err := r.VerifyMountIdentityPlan(ctx, &forged, protocolNFS); err != nil {
		t.Fatalf("original plan replay should remain valid: %v", err)
	}
	// Simulate replay after namespace UID retirement/reclaim: authoritative
	// plan can no longer be re-resolved and must fail closed.
	if err := r.RetireNamespace(ctx, "uid-plan"); err != nil {
		t.Fatalf("RetireNamespace: %v", err)
	}
	if err := r.VerifyMountIdentityPlan(ctx, plan, protocolNFS); !errors.Is(err, ErrNamespaceRetired) {
		t.Fatalf("replay after retirement error = %v, want ErrNamespaceRetired", err)
	}
}

func TestIDBoundaryRejectsAllOnesSentinel(t *testing.T) {
	if err := validateReservedID("UID", math.MaxUint32, DefaultMinAllowedID); !errors.Is(err, ErrReservedID) {
		t.Fatalf("validateReservedID MaxUint32 error = %v, want ErrReservedID", err)
	}
	if _, err := parseVolumeMountGroup(strconv.FormatUint(uint64(math.MaxUint32), 10), DefaultMinAllowedID); !errors.Is(err, ErrReservedID) || !errors.Is(err, ErrInvalidVolumeMountGroup) {
		t.Fatalf("parseVolumeMountGroup MaxUint32 error = %v, want both reserved and invalid", err)
	}
	if err := ValidateADGroupSID("S-1-5-21-4294967294-1-2-3"); err != nil {
		t.Fatalf("valid max-minus-one SID component rejected: %v", err)
	}
}

func TestNamespaceIdentityRequiresExplicitRegistryAndUID(t *testing.T) {
	if _, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{}); !errors.Is(err, ErrIdentityRegistryUnavailable) {
		t.Fatalf("nil registry error = %v, want ErrIdentityRegistryUnavailable", err)
	}
	r := nd3MustResolver(t, NamespaceIdentityConfig{})
	if _, err := r.ResolveNamespaceWithUID(context.Background(), "tenant-a", ""); !errors.Is(err, ErrNamespaceUIDRequired) {
		t.Fatalf("empty namespace UID error = %v, want ErrNamespaceUIDRequired", err)
	}
}
