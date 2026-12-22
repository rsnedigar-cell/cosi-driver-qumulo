// Package simulator provides a version-recorded Qumulo Core contract fixture
// set and a stateful in-process Qumulo REST array simulator with deterministic
// commit-point fault injection.
package simulator

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ETagIfMatchMode selects how the simulator's conditional-write validators
// behave. "enforced" validates If-Match and advances the ETag on every write;
// "ignored" accepts stale If-Match values and leaves the ETag unchanged (the
// Core behavior the driver must detect and refuse); "weak" emits W/"..." ETags
// that cannot be used as strong If-Match validators; "absent" emits no ETag at
// all and accepts writes regardless of If-Match (recorded Core 7.11 bucket
// policy behavior).
type ETagIfMatchMode string

const (
	ETagIfMatchEnforced ETagIfMatchMode = "enforced"
	ETagIfMatchIgnored  ETagIfMatchMode = "ignored"
	ETagIfMatchWeak     ETagIfMatchMode = "weak"
	ETagIfMatchAbsent   ETagIfMatchMode = "absent"
)

// Recorded fixture path keys. Templates use {name} and {ref} placeholders.
const (
	FixtureVersion          = "/v1/version"
	FixtureFileSystem       = "/v1/file-system"
	FixtureS3Settings       = "/v1/s3/settings"
	FixtureBuckets          = "/v1/s3/buckets/"
	FixtureBucketPolicy     = "/v1/s3/buckets/{name}/policy"
	FixtureAccessKeys       = "/v1/s3/access-keys/"
	FixtureFileAttributes   = "/v1/files/{ref}/info/attributes"
	FixtureFileEntries      = "/v1/files/{ref}/entries/"
	FixtureQuotas           = "/v1/files/quotas/"
	FixtureNFSExports       = "/v2/nfs/exports/"
	FixtureSMBShares        = "/v2/smb/shares/"
	FixtureSnapshots        = "/v3/snapshots/"
	FixtureSnapshotsV2Alias = "/v2/snapshots/"
	FixtureTreeDeleteJobs   = "/v1/tree-delete/jobs/"
)

// CoreVersionProfile describes one recorded Qumulo Core release and the REST
// contract observed on it.
type CoreVersionProfile struct {
	Version      string
	RevisionID   string
	Build        string
	VerifiedLive bool
	S3           bool
	Quotas       bool
	Snapshots    bool
	NFS          bool
	SMB          bool
	// AccessKeyUserCannotCombineWithPaging records the 7.9.2.2 contract lock
	// where GET /v1/s3/access-keys/?user=... rejects limit/after parameters.
	AccessKeyUserCannotCombineWithPaging bool
	// AuthIDUserReference records Core 7.11's ?user=auth_id:<id> form; a bare
	// auth_id is answered as not found.
	AuthIDUserReference bool
	// ETagIfMatchMode records the validator behavior for quota, NFS, SMB and
	// ACL writes. Bucket policies are modeled separately below because Core
	// 7.11 dropped their strong validator while other endpoints kept theirs.
	ETagIfMatchMode ETagIfMatchMode
	// PolicyETagIfMatchMode records the bucket-policy endpoint contract.
	// Core 7.9.2.2/7.10.0 emit a strong ETag and enforce If-Match; Core 7.11.0
	// build 393623.1.162 emits no policy ETag and accepts a stale If-Match
	// with HTTP 200.
	PolicyETagIfMatchMode ETagIfMatchMode
	Fixtures              map[string]json.RawMessage
}

// Fixture returns the recorded fixture for an exact key or a path matching a
// recorded template such as /v1/s3/buckets/{name}/policy.
func (p CoreVersionProfile) Fixture(path string) (json.RawMessage, bool) {
	if raw, ok := p.Fixtures[path]; ok {
		return append(json.RawMessage(nil), raw...), true
	}
	// Longest template first so /v1/s3/buckets/ does not shadow a more
	// specific path below it.
	keys := make([]string, 0, len(p.Fixtures))
	for key := range p.Fixtures {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, key := range keys {
		if fixtureTemplateMatches(key, path) {
			return append(json.RawMessage(nil), p.Fixtures[key]...), true
		}
	}
	return nil, false
}

func fixtureTemplateMatches(template, path string) bool {
	switch template {
	case FixtureBuckets:
		return path == template || path == strings.TrimRight(template, "/")
	case "/v1/files/quotas/":
		return strings.HasPrefix(path, template)
	case FixtureTreeDeleteJobs:
		return strings.HasPrefix(path, template)
	}
	if strings.HasSuffix(template, "/policy") && strings.HasPrefix(template, "/v1/s3/buckets/") {
		return strings.HasPrefix(path, "/v1/s3/buckets/") && strings.HasSuffix(path, "/policy") &&
			len(path) > len("/v1/s3/buckets/")+len("/policy")
	}
	if strings.HasSuffix(template, "/info/attributes") && strings.HasPrefix(template, "/v1/files/") {
		return strings.HasPrefix(path, "/v1/files/") && strings.HasSuffix(path, "/info/attributes")
	}
	if strings.HasSuffix(template, "/entries/") && strings.HasPrefix(template, "/v1/files/") {
		return strings.HasPrefix(path, "/v1/files/") && strings.HasSuffix(path, "/entries/")
	}
	return false
}

// FixturePaths returns the sorted fixture keys recorded for the profile.
func (p CoreVersionProfile) FixturePaths() []string {
	out := make([]string, 0, len(p.Fixtures))
	for key := range p.Fixtures {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// RecordedProfiles returns deep copies of every recorded Core version profile.
func RecordedProfiles() map[string]CoreVersionProfile {
	out := make(map[string]CoreVersionProfile, len(recordedCoreVersions))
	for version, profile := range recordedCoreVersions {
		out[version] = cloneProfile(profile)
	}
	return out
}

// RecordedProfile looks up one recorded Core version profile.
func RecordedProfile(version string) (CoreVersionProfile, bool) {
	profile, ok := recordedCoreVersions[version]
	if !ok {
		return CoreVersionProfile{}, false
	}
	return cloneProfile(profile), true
}

// MustRecordedProfile returns the recorded profile or panics.
func MustRecordedProfile(version string) CoreVersionProfile {
	profile, ok := RecordedProfile(version)
	if !ok {
		panic(fmt.Sprintf("simulator: unknown recorded Qumulo Core version %q", version))
	}
	return profile
}

func cloneProfile(p CoreVersionProfile) CoreVersionProfile {
	out := p
	out.Fixtures = make(map[string]json.RawMessage, len(p.Fixtures))
	for key, raw := range p.Fixtures {
		out.Fixtures[key] = append(json.RawMessage(nil), raw...)
	}
	return out
}

var recordedCoreVersions = map[string]CoreVersionProfile{
	"7.9.2.2": newRecordedProfile("7.9.2.2", "Qumulo Core 7.9.2.2", "", false, true, false),
	"7.10.0":  newRecordedProfile("7.10.0", "Qumulo Core 7.10.0", "", false, false, false),
	"7.11.0":  newRecordedProfile("7.11.0", "Qumulo Core 7.11.0", "393623.1.162", true, false, true),
}

func newRecordedProfile(version, revision, build string, verifiedLive, accessKeyUserCannotCombine, authIDUserReference bool) CoreVersionProfile {
	policyMode := ETagIfMatchEnforced
	if version == "7.11.0" {
		policyMode = ETagIfMatchAbsent
	}
	return CoreVersionProfile{
		Version:                              version,
		RevisionID:                           revision,
		Build:                                build,
		VerifiedLive:                         verifiedLive,
		S3:                                   true,
		Quotas:                               true,
		Snapshots:                            true,
		NFS:                                  true,
		SMB:                                  true,
		AccessKeyUserCannotCombineWithPaging: accessKeyUserCannotCombine,
		AuthIDUserReference:                  authIDUserReference,
		ETagIfMatchMode:                      ETagIfMatchEnforced,
		PolicyETagIfMatchMode:                policyMode,
		Fixtures:                             recordedFixtures(version),
	}
}

func recordedFixtures(version string) map[string]json.RawMessage {
	nfsRestriction := `"host_restrictions":["192.0.2.0/24"],"require_privileged_port":false,"read_only":false,"required_authentication_mode":"AUTHENTICATION_MODE_NONE","user_mapping":"NFS_MAP_NONE"`
	// require_tls was added in Core 7.11.0; pre-7.11 captures must not contain
	// the field.
	if version == "7.11.0" {
		nfsRestriction += `,"require_tls":false`
	}
	smbShare := `"id":"31","share_name":"recorded-share","fs_path":"/recorded/dir","description":"recorded fixture share","permissions":[{"type":"ALLOWED","trustee":{"domain":"WORLD","name":"Everyone"},"rights":["READ","WRITE"]}],"network_permissions":[{"type":"ALLOWED","address_ranges":["192.0.2.0/24"],"rights":["READ","WRITE"]}],"access_based_enumeration_enabled":true,"default_file_create_mode":"0644","default_directory_create_mode":"0755","bytes_per_sector":"512","require_encryption":true`
	if version != "7.9.2.2" {
		smbShare += `,"expand_fs_path_variables":false,"offline_files_caching_mode":"NO_CACHING"`
	}
	snapshot := fmt.Sprintf(`{"entries":[{"id":1001,"name":"1001_csi-fixture","timestamp":"2026-08-17T00:00:00Z","source_file_id":"file-100","policy_id":null,"expiration":"","in_delete":false}],"paging":{"next":null}}`)
	treeJob := `{"id":"file-100","status":"RUNNING","last_error_message":null}`
	if version == "7.11.0" {
		treeJob = `{"id":"file-100","status":"RUNNING","last_error_message":null,"aborted":false}`
	}
	// The file-system fixture's field names, string encoding and lack of a used
	// size follow Qumulo's published REST reference: 100 TiB total, 80 TiB free.
	fixtures := map[string]json.RawMessage{
		FixtureVersion:          []byte(fmt.Sprintf(`{"revision_id":%q}`, "Qumulo Core "+version)),
		FixtureFileSystem:       []byte(`{"block_size_bytes":4096,"total_size_bytes":"109951162777600","free_size_bytes":"87960930222080","snapshot_size_bytes":"1099511627776"}`),
		FixtureS3Settings:       []byte(`{"enabled":true,"base_path":"/","https":true,"port":9000}`),
		FixtureBuckets:          []byte(`{"buckets":[{"name":"recorded-bucket","creation_time":"2026-08-17T00:00:00Z","path":"/recorded-bucket","anonymous_access_enabled":false,"versioning":"Unversioned","lock_config":{"enabled":false}}]}`),
		FixtureBucketPolicy:     []byte(`{"Version":"2012-10-17","Id":"recorded-policy","Statement":[{"Sid":"cosi-cosi-0123456789abcdef0123456789abcdef","Effect":"Allow","Principal":{"Qumulo":["auth_id:500"]},"Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::recorded-bucket/*"]}]}`),
		FixtureAccessKeys:       []byte(`{"entries":[{"access_key_id":"AKIAEXAMPLE00000001","owner":{"domain":"LOCAL","auth_id":"500","name":"recorded-user"},"creation_time":"2026-08-17T00:00:00Z"}],"paging":{"next":null}}`),
		FixtureFileAttributes:   []byte(`{"id":"file-100","path":"/recorded/dir","name":"dir","mode":"0755","owner":"500","group":"513","type":"FS_FILE_TYPE_DIRECTORY","size":"0","num_links":2,"access_time":"2026-08-17T00:00:00Z","modification_time":"2026-08-17T00:00:00Z","creation_time":"2026-08-17T00:00:00Z","lock":{"legal_hold":false},"extended_attributes":{"hidden":false}}`),
		FixtureFileEntries:      []byte(`{"path":"/recorded/dir","id":"file-100","child_count":2,"files":[{"path":"/recorded/dir/a.txt","name":"a.txt","type":"FS_FILE_TYPE_FILE","id":"file-101","mode":"0644","size":"12"},{"path":"/recorded/dir/sub","name":"sub","type":"FS_FILE_TYPE_DIRECTORY","id":"file-102","mode":"0755","size":"0"}],"paging":{"next":null}}`),
		FixtureQuotas:           []byte(`{"id":"file-100","limit":"1099511627776"}`),
		FixtureNFSExports:       []byte(`[{"id":"17","export_path":"/recorded-export","fs_path":"/recorded/dir","description":"recorded fixture export","restrictions":[{` + nfsRestriction + `}],"fields_to_present_as_32_bit":["FILE_IDS"]}]`),
		FixtureSMBShares:        []byte(`[{` + smbShare + `}]`),
		FixtureSnapshots:        []byte(snapshot),
		FixtureSnapshotsV2Alias: []byte(snapshot),
		FixtureTreeDeleteJobs:   []byte(treeJob),
	}
	return fixtures
}
