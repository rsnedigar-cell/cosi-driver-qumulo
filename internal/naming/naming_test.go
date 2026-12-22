package naming

import (
	"strings"
	"testing"
)

func TestBucketName_Passthrough(t *testing.T) {
	got, err := BucketName("", "photos-prod")
	if err != nil {
		t.Fatal(err)
	}
	if got != "photos-prod" {
		t.Fatalf("got %q", got)
	}
}

func TestBucketName_SanitizeAndHash(t *testing.T) {
	got, err := BucketName("team-", "My.Bucket_Name")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBucketName(got); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "team-") {
		t.Fatalf("missing prefix: %q", got)
	}
	// hash suffix required because sanitization changed the input
	if !strings.Contains(got[len("team-"):], "-") {
		t.Fatalf("expected hash suffix, got %q", got)
	}
	again, err := BucketName("team-", "My.Bucket_Name")
	if err != nil {
		t.Fatal(err)
	}
	if again != got {
		t.Fatalf("not deterministic: %q vs %q", got, again)
	}
}

func TestBucketName_Clamp63(t *testing.T) {
	long := strings.Repeat("a", 80)
	got, err := BucketName("pfx-", long)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 63 {
		t.Fatalf("len=%d want 63 (%q)", len(got), got)
	}
	if err := ValidateBucketName(got); err != nil {
		t.Fatal(err)
	}
}

func TestBucketNameResistsFormer32BitCollision(t *testing.T) {
	left, err := BucketName("", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa51920")
	if err != nil {
		t.Fatal(err)
	}
	right, err := BucketName("", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa106464")
	if err != nil {
		t.Fatal(err)
	}
	if left == right {
		t.Fatalf("distinct COSI names collapsed to bucket %q", left)
	}
}

func TestValidateBucketName(t *testing.T) {
	cases := []struct {
		name    string
		wantErr bool
	}{
		{"abc", false},
		{"a", true},
		{"ab", true},
		{"-abc", true},
		{"abc-", true},
		{"ab.c", true},
		{"ABC", true},
		{"has_underscore", true},
		{strings.Repeat("a", 63), false},
		{strings.Repeat("a", 64), true},
	}
	for _, tc := range cases {
		err := ValidateBucketName(tc.name)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateBucketName(%q) err=%v wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

func TestUsername_DeterministicAndPrefixed(t *testing.T) {
	u1 := Username("q1:qumulo:host:8000:photos", "photos-access")
	u2 := Username("q1:qumulo:host:8000:photos", "photos-access")
	u3 := Username("q1:qumulo:host:8000:photos", "other")
	if u1 != u2 {
		t.Fatal("not deterministic")
	}
	if u1 == u3 {
		t.Fatal("collision across access names")
	}
	if !IsDriverUser(u1) {
		t.Fatalf("expected driver user %q", u1)
	}
	if len(strings.TrimPrefix(u1, userPrefix)) != 32 {
		t.Fatalf("new driver username lacks 128-bit suffix: %q", u1)
	}
	if !IsDriverUser("cosi-0123456789ab") {
		t.Fatal("legacy driver username must remain revocable")
	}
	if IsDriverUser("admin") || IsDriverUser("cosi-nothexzzzz") {
		t.Fatal("false positive")
	}
}

func TestBucketIDRoundTrip(t *testing.T) {
	id := BucketID{Endpoint: "qumulo.example.com", RESTPort: "8000", BucketName: "team-photos"}
	parsed, err := ParseBucketID(id.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed != id {
		t.Fatalf("%+v != %+v", parsed, id)
	}
}

func TestBucketIDV2RoundTrip(t *testing.T) {
	id := BucketID{
		Endpoint:   "qumulo.example.com",
		RESTPort:   "8000",
		BucketName: "team-photos",
		RootPath:   "/k8s buckets/team-photos",
		RootFileID: "123:456",
	}
	if got := id.String(); !strings.HasPrefix(got, BucketIDVersion+":qumulo:") {
		t.Fatalf("new bucket ID did not use %s: %q", BucketIDVersion, got)
	}
	parsed, err := ParseBucketID(id.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed != id {
		t.Fatalf("%+v != %+v", parsed, id)
	}
}

func TestManagedBucketIDRoundTrip(t *testing.T) {
	id := BucketID{
		Endpoint:   "qumulo.example.com",
		RESTPort:   "8000",
		BucketName: "team-photos",
		RootPath:   "/k8s buckets/team-photos-fingerprint",
		RootFileID: "123:456",
		Managed:    true,
	}
	if got := id.String(); !strings.HasPrefix(got, ManagedBucketIDVersion+":qumulo:") {
		t.Fatalf("managed bucket ID did not use %s: %q", ManagedBucketIDVersion, got)
	}
	parsed, err := ParseBucketID(id.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed != id {
		t.Fatalf("%+v != %+v", parsed, id)
	}
}

func TestParseBucketID_Rejects(t *testing.T) {
	for _, raw := range []string{"", "foo", "q1:nfs:h:8000:b", "q1:qumulo::8000:b", "q2:qumulo:h:8000:b:relative:id", "q2:qumulo:h:8000:b:/root:", "q3:qumulo:h:8000:b:/root:id:foreign"} {
		if _, err := ParseBucketID(raw); err == nil {
			t.Errorf("expected error for %q", raw)
		}
	}
}

func TestAccountIDRoundTrip(t *testing.T) {
	id := AccountID{Endpoint: "q.example", Username: "cosi-abcdef012345", AccessKeyPfx: "AKIA1234"}
	parsed, err := ParseAccountID(id.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed != id {
		t.Fatalf("%+v != %+v", parsed, id)
	}
}

func TestAccountIDV2RoundTrip(t *testing.T) {
	id := AccountID{
		Endpoint:     "q.example",
		Username:     "cosi-abcdef012345",
		AccessKeyPfx: "AKIA1234",
		AuthID:       "123:456",
	}
	if got := id.String(); !strings.HasPrefix(got, AccountIDAuthVersion+":qumulo:") {
		t.Fatalf("new account ID did not use %s: %q", AccountIDAuthVersion, got)
	}
	parsed, err := ParseAccountID(id.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed != id {
		t.Fatalf("%+v != %+v", parsed, id)
	}
}

func TestAccountIDV3RestoreModeRoundTrip(t *testing.T) {
	id := AccountID{
		Endpoint: "q.example", Username: "cosi-abcdef012345", AccessKeyPfx: "AKIA1234",
		AuthID: "123:456", RestoreMode: "0750",
	}
	if got := id.String(); !strings.HasPrefix(got, AccountIDVersion+":qumulo:") {
		t.Fatalf("fallback account ID did not use %s: %q", AccountIDVersion, got)
	}
	parsed, err := ParseAccountID(id.String())
	if err != nil {
		t.Fatal(err)
	}
	if parsed != id {
		t.Fatalf("%+v != %+v", parsed, id)
	}
	if _, err := ParseAccountID("q3:qumulo:q.example:user:key:auth:0999"); err == nil {
		t.Fatal("invalid restore mode was accepted")
	}
}

func TestS3Endpoint(t *testing.T) {
	got := S3Endpoint("https://qumulo.lab:8000", "")
	if got != "https://qumulo.lab:9000" {
		t.Fatalf("got %q", got)
	}
	got = S3Endpoint("qumulo.lab", "9443")
	if got != "https://qumulo.lab:9443" {
		t.Fatalf("got %q", got)
	}
}

func TestRESTBaseURL(t *testing.T) {
	got := RESTBaseURL("qumulo.lab", "8000")
	if got != "https://qumulo.lab:8000" {
		t.Fatalf("got %q", got)
	}
}

func TestRootPath(t *testing.T) {
	if got := RootPath("/k8s-buckets", "photos"); got != "/k8s-buckets/photos" {
		t.Fatalf("got %q", got)
	}
	if got := RootPath("/", "photos"); got != "/photos" {
		t.Fatalf("got %q", got)
	}
}

func TestAccessKeyPrefix(t *testing.T) {
	if got := AccessKeyPrefix("ABCDEFGH1234"); got != "ABCDEFGH" {
		t.Fatalf("got %q", got)
	}
	if got := AccessKeyPrefix("short"); got != "short" {
		t.Fatalf("got %q", got)
	}
}

func requireValidBucketName(t *testing.T, got string) {
	t.Helper()
	if err := ValidateBucketName(got); err != nil {
		t.Fatalf("BucketName produced invalid name %q: %v", got, err)
	}
	if len(got) < minBucketLen || len(got) > maxBucketLen {
		t.Fatalf("bucket name %q length %d outside %d..%d", got, len(got), minBucketLen, maxBucketLen)
	}
	if strings.HasPrefix(got, "-") || strings.HasSuffix(got, "-") {
		t.Fatalf("bucket name %q starts or ends with a hyphen", got)
	}
	if strings.Contains(got, "--") {
		t.Fatalf("bucket name %q contains consecutive hyphens", got)
	}
}

func TestHostPortIPv6(t *testing.T) {
	cases := []struct {
		endpoint, defaultPort, wantHost, wantPort string
	}{
		{"2001:db8::1", "8000", "2001:db8::1", "8000"},
		{"[2001:db8::1]", "8000", "2001:db8::1", "8000"},
		{"[2001:db8::1]:8443", "8000", "2001:db8::1", "8443"},
		{"https://2001:db8::1", "8000", "2001:db8::1", "8000"},
		{"https://[2001:db8::1]", "8000", "2001:db8::1", "8000"},
		{"https://[2001:db8::1]:8443", "8000", "2001:db8::1", "8443"},
		{"HTTPS://[2001:DB8::1]", "8000", "2001:DB8::1", "8000"},
		{"::1", "8000", "::1", "8000"},
		{"[::1]:8000", "9000", "::1", "8000"},
		{"::ffff:192.0.2.1", "8000", "::ffff:192.0.2.1", "8000"},
		{"[::ffff:192.0.2.1]:8000", "9000", "::ffff:192.0.2.1", "8000"},
		{"fe80::1%eth0", "8000", "fe80::1%eth0", "8000"},
		{"[fe80::1%eth0]", "8000", "fe80::1%eth0", "8000"},
		{"[fe80::1%25eth0]", "8000", "fe80::1%eth0", "8000"},
		{"[fe80::1%25eth0]:8443", "8000", "fe80::1%eth0", "8443"},
		{"qumulo.example.com", "8000", "qumulo.example.com", "8000"},
		{"qumulo.example.com:8443", "8000", "qumulo.example.com", "8443"},
		{"192.0.2.10:8443", "8000", "192.0.2.10", "8443"},
		{"https://[2001:db8::1]:8443/some/path", "8000", "2001:db8::1", "8443"},
		{"  [2001:db8::1]:8443  ", "8000", "2001:db8::1", "8443"},
	}
	for _, tc := range cases {
		host, port := HostPort(tc.endpoint, tc.defaultPort)
		if host != tc.wantHost || port != tc.wantPort {
			t.Errorf("HostPort(%q, %q) = (%q, %q), want (%q, %q)", tc.endpoint, tc.defaultPort, host, port, tc.wantHost, tc.wantPort)
		}
		if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
			t.Errorf("HostPort(%q) returned bracketed host %q; want bare host for JoinHostPort", tc.endpoint, host)
		}
	}
}

func TestNormalizeEndpointIPv6(t *testing.T) {
	cases := []struct{ endpoint, defaultPort, want string }{
		{"2001:db8::1", "8000", "[2001:db8::1]:8000"},
		{"[2001:db8::1]", "8000", "[2001:db8::1]:8000"},
		{"[2001:db8::1]:8443", "8000", "[2001:db8::1]:8443"},
		{"https://2001:db8::1", "8000", "[2001:db8::1]:8000"},
		{"https://[2001:db8::1]:8443", "8000", "[2001:db8::1]:8443"},
		{"::1", "8000", "[::1]:8000"},
		{"fe80::1%eth0", "8000", "[fe80::1%eth0]:8000"},
		{"[fe80::1%25eth0]:8443", "8000", "[fe80::1%eth0]:8443"},
		{"qumulo.example.com", "8000", "qumulo.example.com:8000"},
		{"192.0.2.10", "8000", "192.0.2.10:8000"},
	}
	for _, tc := range cases {
		if got := NormalizeEndpoint(tc.endpoint, tc.defaultPort); got != tc.want {
			t.Errorf("NormalizeEndpoint(%q, %q) = %q, want %q", tc.endpoint, tc.defaultPort, got, tc.want)
		}
	}
	// Every spelling of the same endpoint canonicalizes identically, so
	// same-cluster comparisons cannot miss on brackets alone.
	for _, form := range []string{"2001:db8::1", "[2001:db8::1]", "https://2001:db8::1", "https://[2001:db8::1]"} {
		if got := NormalizeEndpoint(form, "8000"); got != "[2001:db8::1]:8000" {
			t.Errorf("NormalizeEndpoint(%q) = %q, want [2001:db8::1]:8000", form, got)
		}
	}
	for _, form := range []string{"[2001:db8::1]:8443", "https://[2001:db8::1]:8443"} {
		if got := NormalizeEndpoint(form, "8000"); got != "[2001:db8::1]:8443" {
			t.Errorf("NormalizeEndpoint(%q) = %q, want [2001:db8::1]:8443", form, got)
		}
	}
}

func TestS3EndpointIPv6(t *testing.T) {
	cases := []struct{ endpoint, s3Port, want string }{
		{"2001:db8::1", "", "https://[2001:db8::1]:9000"},
		{"[2001:db8::1]", "", "https://[2001:db8::1]:9000"},
		{"[2001:db8::1]:8000", "9443", "https://[2001:db8::1]:9443"},
		{"https://2001:db8::1", "", "https://[2001:db8::1]:9000"},
		{"https://[2001:db8::1]:8000", "", "https://[2001:db8::1]:9000"},
		{"::1", "9001", "https://[::1]:9001"},
	}
	for _, tc := range cases {
		if got := S3Endpoint(tc.endpoint, tc.s3Port); got != tc.want {
			t.Errorf("S3Endpoint(%q, %q) = %q, want %q", tc.endpoint, tc.s3Port, got, tc.want)
		}
	}
}

func TestRESTBaseURLIPv6(t *testing.T) {
	cases := []struct{ endpoint, restPort, want string }{
		{"2001:db8::1", "8000", "https://[2001:db8::1]:8000"},
		{"[2001:db8::1]", "8000", "https://[2001:db8::1]:8000"},
		{"https://[2001:db8::1]", "", "https://[2001:db8::1]:8000"},
		{"https://2001:db8::1", "", "https://[2001:db8::1]:8000"},
		{"[2001:db8::1]:8443", "", "https://[2001:db8::1]:8443"},
		// An explicit restPort argument overrides the endpoint port, as
		// before; the host spelling must still come out bracketed.
		{"[2001:db8::1]:8443", "8000", "https://[2001:db8::1]:8000"},
		{"::1", "8000", "https://[::1]:8000"},
	}
	for _, tc := range cases {
		if got := RESTBaseURL(tc.endpoint, tc.restPort); got != tc.want {
			t.Errorf("RESTBaseURL(%q, %q) = %q, want %q", tc.endpoint, tc.restPort, got, tc.want)
		}
	}
}

func TestBucketIDIPv6RoundTrip(t *testing.T) {
	for _, endpoint := range []string{"2001:db8::1", "[2001:db8::1]", "::1"} {
		id := BucketID{
			Endpoint: endpoint, RESTPort: "8000", BucketName: "team-photos",
			RootPath: "/k8s-buckets/team-photos", RootFileID: "4210:7", Managed: true,
		}
		parsed, err := ParseBucketID(id.String())
		if err != nil {
			t.Fatalf("ParseBucketID(%q) for endpoint %q: %v", id.String(), endpoint, err)
		}
		if parsed != id {
			t.Fatalf("bucket ID round trip for endpoint %q: %+v != %+v", endpoint, parsed, id)
		}
		host, port := HostPort(parsed.Endpoint, parsed.RESTPort)
		if want := strings.Trim(endpoint, "[]"); host != want || port != "8000" {
			t.Fatalf("HostPort(%q) = (%q, %q), want (%q, 8000)", parsed.Endpoint, host, port, want)
		}
		legacy := BucketID{Endpoint: endpoint, RESTPort: "8000", BucketName: "legacy-photos"}
		parsedLegacy, err := ParseBucketID(legacy.String())
		if err != nil || parsedLegacy != legacy {
			t.Fatalf("legacy bucket ID round trip for endpoint %q: %+v err=%v", endpoint, parsedLegacy, err)
		}
	}
}

func TestAccountIDIPv6RoundTrip(t *testing.T) {
	for _, endpoint := range []string{"2001:db8::1", "[2001:db8::1]", "::1"} {
		id := AccountID{
			Endpoint: endpoint, Username: "cosi-0123456789abcdef0123456789abcdef",
			AccessKeyPfx: "AKIA1234", AuthID: "9:2", RestoreMode: "0750",
		}
		parsed, err := ParseAccountID(id.String())
		if err != nil {
			t.Fatalf("ParseAccountID(%q) for endpoint %q: %v", id.String(), endpoint, err)
		}
		if parsed != id {
			t.Fatalf("account ID round trip for endpoint %q: %+v != %+v", endpoint, parsed, id)
		}
	}
}

func TestBucketNameLengthBoundaries(t *testing.T) {
	cases := []struct {
		prefix, input string
		wantErr       bool
		wantExact     string // empty means only validity (and length below) is checked
		wantLen       int    // 0 means any legal length
	}{
		{"", "", true, "", 0},
		{"", "a", true, "", 0},
		{"", "ab", true, "", 0},
		{"", "abc", false, "abc", 3},
		{"x-", "a", false, "x-a", 3},
		{"", strings.Repeat("a", 62), false, strings.Repeat("a", 62), 62},
		{"", strings.Repeat("a", 63), false, strings.Repeat("a", 63), 63},
		{"", strings.Repeat("a", 64), false, "", 63},
		{"p", strings.Repeat("a", 62), false, "p" + strings.Repeat("a", 62), 63},
		{"p", strings.Repeat("a", 63), false, "", 63},
		{strings.Repeat("p", 62), "abc", false, "", 63},
	}
	for _, tc := range cases {
		got, err := BucketName(tc.prefix, tc.input)
		if tc.wantErr {
			if err == nil {
				t.Errorf("BucketName(%q, %q) = %q, want error", tc.prefix, tc.input, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("BucketName(%q, %q): %v", tc.prefix, tc.input, err)
			continue
		}
		requireValidBucketName(t, got)
		if tc.wantExact != "" && got != tc.wantExact {
			t.Errorf("BucketName(%q, %q) = %q, want %q", tc.prefix, tc.input, got, tc.wantExact)
		}
		if tc.wantLen != 0 && len(got) != tc.wantLen {
			t.Errorf("BucketName(%q, %q) = %q len %d, want len %d", tc.prefix, tc.input, got, len(got), tc.wantLen)
		}
		again, err := BucketName(tc.prefix, tc.input)
		if err != nil || again != got {
			t.Errorf("BucketName(%q, %q) not deterministic: %q vs %q err=%v", tc.prefix, tc.input, got, again, err)
		}
	}
}

func TestBucketNameTruncationPreservesHashSuffix(t *testing.T) {
	// Distinct inputs that agree on every retained character after
	// truncation must still differ: the 32-hex-char hash suffix is always
	// preserved when a name is clamped to 63 characters.
	pairs := [][2]string{
		{strings.Repeat("a", 60) + "1111", strings.Repeat("a", 60) + "2222"},
		{strings.Repeat("A", 60) + "1", strings.Repeat("A", 60) + "2"},
		{strings.Repeat("ab-cd-", 15) + "first-extra", strings.Repeat("ab-cd-", 15) + "second-extra"},
	}
	for _, pair := range pairs {
		left, err := BucketName("", pair[0])
		if err != nil {
			t.Fatal(err)
		}
		right, err := BucketName("", pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if left == right {
			t.Fatalf("distinct inputs %q and %q collapsed to %q", pair[0], pair[1], left)
		}
		for _, got := range []string{left, right} {
			requireValidBucketName(t, got)
			// 63 unless trimming a hyphen at the truncation boundary
			// (one of the pairs above) leaves the name one char shorter.
			if len(got) > maxBucketLen || len(got) < maxBucketLen-1 {
				t.Fatalf("truncated name %q len %d, want %d or %d", got, len(got), maxBucketLen-1, maxBucketLen)
			}
			if got[len(got)-nameHashLen-1] != '-' {
				t.Fatalf("truncated name %q lacks hash suffix separator", got)
			}
			for _, r := range got[len(got)-nameHashLen:] {
				if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
					t.Fatalf("truncated name %q has non-hex hash suffix", got)
				}
			}
		}
	}
	// Same guarantee with a class prefix consuming part of the budget:
	// 4 + 61 chars must clamp to 63 with the hash suffix preserved.
	left, err := BucketName("pfx-", strings.Repeat("a", 60)+"1")
	if err != nil {
		t.Fatal(err)
	}
	right, err := BucketName("pfx-", strings.Repeat("a", 60)+"2")
	if err != nil {
		t.Fatal(err)
	}
	if left == right || len(left) != 63 || len(right) != 63 {
		t.Fatalf("prefixed truncation collided or mis-sized: %q (%d) vs %q (%d)", left, len(left), right, len(right))
	}
	requireValidBucketName(t, left)
	requireValidBucketName(t, right)
}

func TestBucketNameSanitizesEdgeShapes(t *testing.T) {
	inputs := []string{
		"My.Bucket_Name",
		"UPPERCASE-BUCKET",
		"-leading-hyphens",
		"trailing-hyphens-",
		"--both--ends--",
		"a--b---c",
		"a__b__c",
		"a  b\tc",
		`a/b\c:d;e,f`,
		"héllo-bucket",
		".leading-dot",
		"trailing-dot.",
		"a.b.c.d",
		"ab!",
		"...",
		"!!!",
	}
	for _, input := range inputs {
		got, err := BucketName("", input)
		if err != nil {
			t.Errorf("BucketName(%q): %v", input, err)
			continue
		}
		requireValidBucketName(t, got)
		again, err := BucketName("", input)
		if err != nil || again != got {
			t.Errorf("BucketName(%q) not deterministic: %q vs %q err=%v", input, got, again, err)
		}
	}
	// Sanitization must not merge identities: inputs that differ only in
	// case, separators, or runs of hyphens keep distinct bucket names.
	distinct := [][2]string{
		{"UPPER", "upper"},
		{"a--b", "a-b"},
		{"a_b", "a-b"},
		{"a.b-c", "ab-c"},
		{"a/b", "a-b"},
	}
	for _, pair := range distinct {
		left, err := BucketName("", pair[0])
		if err != nil {
			t.Fatal(err)
		}
		right, err := BucketName("", pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if left == right {
			t.Errorf("BucketName(%q) and BucketName(%q) both produced %q", pair[0], pair[1], left)
		}
	}
}

func TestBucketNamePrefixSanitized(t *testing.T) {
	clean, err := BucketName("team-", "photos")
	if err != nil {
		t.Fatal(err)
	}
	if clean != "team-photos" {
		t.Fatalf("clean prefix spelling changed: %q, want team-photos", clean)
	}
	// Dirty prefixes are sanitized to the same "team-" shape, never make
	// the result illegal, and (because sanitization changed something)
	// gain the hash suffix instead of silently colliding with the clean
	// prefix's name.
	for _, prefix := range []string{"TEAM-", "team_", "-team-", "team--", "te.am-"} {
		got, err := BucketName(prefix, "photos")
		if err != nil {
			t.Fatalf("BucketName(%q, photos): %v", prefix, err)
		}
		requireValidBucketName(t, got)
		if !strings.HasPrefix(got, "team-") {
			t.Errorf("BucketName(%q, photos) = %q, want team- prefix", prefix, got)
		}
		if got == clean {
			t.Errorf("dirty prefix %q silently collided with clean prefix name %q", prefix, got)
		}
	}
	// A prefix with no trailing separator stays separator-free.
	noSep, err := BucketName("team", "photos")
	if err != nil {
		t.Fatal(err)
	}
	if noSep != "teamphotos" {
		t.Fatalf("BucketName(team, photos) = %q, want teamphotos", noSep)
	}
	upperNoSep, err := BucketName("TEAM", "photos")
	if err != nil {
		t.Fatal(err)
	}
	requireValidBucketName(t, upperNoSep)
	if !strings.HasPrefix(upperNoSep, "teamphotos-") || upperNoSep == noSep {
		t.Fatalf("uppercase separator-free prefix = %q, want hashed teamphotos- name distinct from %q", upperNoSep, noSep)
	}
	// A prefix of nothing but separators sanitizes away; the hash suffix
	// (sanitization changed the prefix) keeps the name legal.
	got, err := BucketName(strings.Repeat("-", 70), "photos")
	if err != nil {
		t.Fatal(err)
	}
	requireValidBucketName(t, got)
	if !strings.HasPrefix(got, "photos-") {
		t.Fatalf("separator-only prefix name %q, want photos- hashed name", got)
	}
	// An over-long dirty prefix is truncated with the hash suffix intact.
	got, err = BucketName(strings.Repeat("P", 40)+"-", "photos")
	if err != nil {
		t.Fatal(err)
	}
	requireValidBucketName(t, got)
	if len(got) != maxBucketLen {
		t.Fatalf("long dirty prefix name %q len %d, want %d", got, len(got), maxBucketLen)
	}
}

func TestBucketNameIPLikeNames(t *testing.T) {
	// Dotted quads lose their periods and gain the hash suffix; hyphen
	// quads are forced through the hash too. Neither spelling may come
	// back as an IP-like bucket name.
	for _, input := range []string{"192.168.0.1", "192-168-0-1", "255-255-255-255"} {
		got, err := BucketName("", input)
		if err != nil {
			t.Fatalf("BucketName(%q): %v", input, err)
		}
		requireValidBucketName(t, got)
		if isIPLikeBucketName(got) {
			t.Fatalf("BucketName(%q) = %q is still IP-like", input, got)
		}
		if got == input {
			t.Fatalf("BucketName(%q) returned the IP-like input unchanged", input)
		}
	}
	// Names that merely resemble a quad stay exact passthroughs when clean.
	for _, input := range []string{"999-168-0-1", "192-168-0-256", "192-168-0-1a", "010-0-0-1", "192-168-0"} {
		got, err := BucketName("", input)
		if err != nil {
			t.Fatalf("BucketName(%q): %v", input, err)
		}
		if got != input {
			t.Errorf("BucketName(%q) = %q, want exact passthrough", input, got)
		}
	}
	// A prefix in front of a quad is no longer an IP address spelling.
	got, err := BucketName("net-", "192-168-0-1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "net-192-168-0-1" {
		t.Fatalf("prefixed quad = %q, want net-192-168-0-1", got)
	}
}

func TestValidateBucketNameIPLike(t *testing.T) {
	cases := []struct {
		name    string
		wantErr bool
	}{
		{"192.168.0.1", true},
		{"192-168-0-1", true},
		{"255-255-255-255", true},
		{"0-0-0-0", true},
		{"2001:db8::1", true},
		{"999-168-0-1", false},
		{"192-168-0-256", false},
		{"192-168-0-1a", false},
		{"192-168-0", false},
		{"192-168-0-1-5", false},
		// Consecutive interior hyphens remain legal for pre-existing
		// imported buckets; BucketName generation collapses them, but
		// validation mirrors what Qumulo accepts.
		{"a--b", false},
		{"-abc", true},
		{"abc-", true},
		{strings.Repeat("a", 63), false},
	}
	for _, tc := range cases {
		err := ValidateBucketName(tc.name)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateBucketName(%q) err=%v wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}
