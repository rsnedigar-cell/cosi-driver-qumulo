// Package fakequmulo is an httptest server covering the Qumulo REST surface
// the COSI driver uses, including error envelopes, ETag conflicts, the
// 2-key limit, and once-only secret display.
package fakequmulo

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type Server struct {
	*httptest.Server
	mu sync.Mutex

	Version     string
	S3Enabled   bool
	S3BasePath  string
	RequireAuth bool
	Token       string

	Buckets         map[string]*bucketState
	Users           map[string]*userState
	Quota           map[string]int64
	Files           map[string]string // path → file id
	fileMetadata    map[string]fakeMetadata
	FileData        map[string][]byte // regular-file ID to contents
	ACLs            map[string]*qumulo.ACL
	Modes           map[string]string
	Exports         map[string]*fileProtocolResource
	Shares          map[string]*fileProtocolResource
	fileProtocolSeq int64
	fileSeq         uint64
	bucketSeq       int64
	TreeJobs        []string // submitted job history

	// TreeDeletePolls controls how many RUNNING responses a newly submitted
	// job returns before GET reports the documented 404 completion signal.
	TreeDeletePolls int
	// TreeDeleteError makes newly submitted jobs abort with this message.
	TreeDeleteError string
	treeDeleteJobs  map[string]*treeDeleteState

	PolicyConflictN atomic.Int32 // remaining forced 412s on policy PUT
	ACLConflictN    atomic.Int32 // remaining forced 412s on ACL PUT
	QuotaConflictN  atomic.Int32 // remaining forced 412s on quota PUT
	HideListN       atomic.Int32 // bucket listings to serve empty (miss injection)
	FailTreeDeleteN atomic.Int32 // tree-delete requests to fail before queuing
	UserSeq         atomic.Int64 // unique auth id across same-name recreation
	FailNext        string       // error_class to inject on next mutating call
	FailACLGet      bool         // inject a 500 on GET /info/acl
	FailACLPut      bool         // inject a 400 on PUT /info/acl
	FailPolicyPut   bool         // inject a 400 on bucket policy PUT
	RejectPrivate   bool         // legacy Core: reject create with "private" field
	// PolicyValidator selects enforced (default), ignored, rejected, or missing-etag behavior.
	PolicyValidator      string
	BareUserList         bool
	TombstoneDeletedKeys bool
	tombstonedKeys       []qumulo.AccessKey

	FileTypes               map[string]string
	FileBodies              map[string][]byte
	fileVerifiers           map[string]string
	Snapshots               []qumulo.Snapshot
	SnapshotTrees           map[int]map[string]fakeNode
	FailCopy                bool
	DirectoryPageSize       int
	DirectoryMissingPaging  bool
	DirectoryShortReply     bool
	CopyChunkSize           int
	CopyStall               bool
	CopyEmptyReply          bool
	CorruptLastCopyByte     bool
	SnapshotDeletePolls     int
	snapshotDeleteRemaining map[int]int
	FailSnapshotList        bool
	snapshotSeq             atomic.Int64
}

type fakeMetadata struct {
	Owner    string `json:"owner"`
	Group    string `json:"group"`
	Access   string `json:"access_time"`
	Modified string `json:"modification_time"`
	Created  string `json:"creation_time"`
}

func (s *Server) metadataFor(id string) fakeMetadata {
	if m, ok := s.fileMetadata[id]; ok {
		return m
	}
	const ts = "2026-04-10T12:00:01.111Z"
	return fakeMetadata{"500", "513", ts, ts, ts}
}

type fakeNode struct {
	Metadata    fakeMetadata
	ExplicitACL bool
	ID          string
	Path        string
	Name        string
	Type        string
	Mode        string
	Body        []byte
}

type bucketState struct {
	qumulo.Bucket
	Policy     *qumulo.Policy
	ETag       int
	Uploads    map[string]qumulo.MultipartUpload
	NotEmpty   bool
	HasUploads bool
}

type userState struct {
	qumulo.LocalUser
	Password string
	Keys     []storedKey
}

type storedKey struct {
	qumulo.AccessKey
	secretShown bool
}

type treeDeleteState struct {
	remainingPolls   int
	lastErrorMessage *string
}

func New() *Server {
	s := &Server{
		Version:                 "Qumulo Core 7.9.2.1",
		S3Enabled:               true,
		S3BasePath:              "/",
		RequireAuth:             true,
		Token:                   "test-token",
		Buckets:                 map[string]*bucketState{},
		Users:                   map[string]*userState{},
		Quota:                   map[string]int64{},
		Files:                   map[string]string{},
		FileTypes:               map[string]string{},
		FileBodies:              map[string][]byte{},
		fileVerifiers:           map[string]string{},
		Modes:                   map[string]string{},
		ACLs:                    map[string]*qumulo.ACL{},
		Exports:                 map[string]*fileProtocolResource{},
		Shares:                  map[string]*fileProtocolResource{},
		SnapshotTrees:           map[int]map[string]fakeNode{},
		snapshotDeleteRemaining: map[int]int{},
		treeDeleteJobs:          map[string]*treeDeleteState{},
		FileData:                map[string][]byte{},
		fileMetadata:            map[string]fakeMetadata{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/session/login", s.login)
	mux.HandleFunc("/v1/version", s.version)
	mux.HandleFunc("/v1/s3/settings", s.settings)
	mux.HandleFunc("/v1/s3/buckets/", s.buckets)
	mux.HandleFunc("/v1/s3/access-keys/", s.keys)
	mux.HandleFunc("/v1/users/", s.users)
	mux.HandleFunc("/v1/users", s.users)
	mux.HandleFunc("/v1/groups/", s.groups)
	mux.HandleFunc("/v1/groups", s.groups)
	mux.HandleFunc("/v1/files/quotas/", s.quotas)
	mux.HandleFunc("/v1/tree-delete/jobs/", s.treeDelete)
	mux.HandleFunc("/v1/files/", s.files)
	mux.HandleFunc("/v2/nfs/exports/", s.nfsExports)
	mux.HandleFunc("/v2/smb/shares/", s.smbShares)
	mux.HandleFunc("/v3/snapshots/", s.snapshots)
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.wrap(mux)))
	return s
}

// New711 enables the separately selectable 7.11 fixture behavior. New keeps
// the historical 7.9 fixture for existing regression tests.
func New711() *Server {
	s := New()
	s.Version = "Qumulo Core 7.11.0"
	s.BareUserList = true
	s.TombstoneDeletedKeys = true
	return s
}

func (s *Server) wrap(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.RequireAuth && r.URL.Path != "/v1/session/login" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got != s.Token {
				writeErr(w, http.StatusUnauthorized, qumulo.ErrClassAuthInvalidCreds, "invalid token")
				return
			}
		}
		next.ServeHTTP(w, r)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	if in.Username == "" || in.Password == "" {
		writeErr(w, http.StatusUnauthorized, qumulo.ErrClassAuthInvalidCreds, "bad login")
		return
	}
	s.mu.Lock()
	s.Token = "sess-" + in.Username
	tok := s.Token
	s.mu.Unlock()
	writeJSON(w, 200, map[string]string{"bearer_token": tok})
}

func (s *Server) version(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]string{"revision_id": s.Version})
}

func (s *Server) settings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, qumulo.S3Settings{Enabled: s.S3Enabled, BasePath: s.S3BasePath, HTTPS: true, Port: 9000})
}

func (s *Server) buckets(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/s3/buckets/")
	rest = strings.Trim(rest, "/")
	s.mu.Lock()
	defer s.mu.Unlock()

	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			if s.HideListN.Add(-1) >= 0 {
				writeJSON(w, 200, map[string]any{"buckets": []qumulo.Bucket{}})
				return
			}
			var list []qumulo.Bucket
			for _, b := range s.Buckets {
				if b == nil {
					continue
				}
				list = append(list, b.Bucket)
			}
			writeJSON(w, 200, map[string]any{"buckets": list})
		case http.MethodPost:
			var in qumulo.CreateBucketRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, err.Error())
				return
			}
			if in.Name == "" {
				writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "name required")
				return
			}
			if s.RejectPrivate && in.Private != nil {
				writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "unknown field 'private'")
				return
			}
			if _, ok := s.Buckets[in.Name]; ok {
				writeErr(w, 409, qumulo.ErrClassS3BucketExists, "bucket exists")
				return
			}
			path := in.Path
			if path == "" {
				path = "/" + in.Name
			}
			if existing, exists := s.lookupFile(path); exists {
				s.Files[path] = existing
			} else {
				if in.CreateFSPath != nil && !*in.CreateFSPath {
					writeErr(w, 404, qumulo.ErrClassFSNoSuchEntry, "missing bucket root")
					return
				}
				s.Files[path] = "fid-" + in.Name
			}
			s.bucketSeq++
			b := &bucketState{
				Bucket: qumulo.Bucket{
					Name:         in.Name,
					CreationTime: time.Unix(1700000000, s.bucketSeq).UTC().Format(time.RFC3339Nano),
					Path:         path,
					Versioning:   "Unversioned",
				},
				Policy:  qumulo.EmptyPolicy(),
				ETag:    1,
				Uploads: map[string]qumulo.MultipartUpload{},
			}
			if in.ObjectLockEnabled != nil && *in.ObjectLockEnabled {
				b.LockConfig.Enabled = true
			}
			if in.Private != nil && *in.Private {
				b.Policy = qumulo.EmptyPolicy()
			}
			s.Buckets[in.Name] = b
			writeJSON(w, 200, b.Bucket)
		default:
			w.WriteHeader(405)
		}
		return
	}

	parts := strings.Split(rest, "/")
	name := parts[0]
	// Core 7.9.2.2 lock: there is no GET-by-name — it answers 405 whether
	// or not the bucket exists. Clients must list and filter. Modeling this
	// faithfully forces every unit test through the real fallback path.
	if len(parts) == 1 && r.Method == http.MethodGet {
		w.WriteHeader(405)
		return
	}
	b, ok := s.Buckets[name]
	if !ok {
		writeErr(w, 404, qumulo.ErrClassS3BucketNotFound, "no such bucket")
		return
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodPatch:
			var in qumulo.PatchBucketRequest
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Versioning != nil {
				b.Versioning = *in.Versioning
			}
			if in.LockConfig != nil {
				b.LockConfig = *in.LockConfig
			}
			writeJSON(w, 200, b.Bucket)
		case http.MethodDelete:
			delRoot := r.URL.Query().Get("delete-root-dir") == "true"
			if delRoot && b.HasUploads {
				writeErr(w, 409, qumulo.ErrClassS3UploadsInProgress, "uploads in progress")
				return
			}
			if delRoot && b.NotEmpty {
				writeErr(w, 409, qumulo.ErrClassFSNotEmpty, "root dir not empty")
				return
			}
			delete(s.Buckets, name)
			w.WriteHeader(200)
		default:
			w.WriteHeader(405)
		}
		return
	}
	switch parts[1] {
	case "policy":
		s.policy(w, r, b)
	case "uploads":
		s.uploads(w, r, b, parts[2:])
	default:
		writeErr(w, 404, qumulo.ErrClassRESTNotFound, "unknown")
	}
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request, b *bucketState) {
	switch r.Method {
	case http.MethodGet:
		// Live Core 7.9.2.2 returns the bare policy document with the ETag
		// in the header only — never a {policy, etag} wrapper. The wrapper
		// shape previously used here made the client's decodePolicy read
		// every policy as empty, masking lost statements in RMW tests.
		etag := strconv.Itoa(b.ETag)
		if s.PolicyValidator != "missing-etag" {
			w.Header().Set("ETag", etag)
		}
		writeJSON(w, 200, b.Policy)
	case http.MethodPut:
		if s.FailPolicyPut {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "injected policy PUT failure")
			return
		}
		if s.PolicyConflictN.Add(-1) >= 0 {
			writeErr(w, 412, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		ifMatch := strings.Trim(r.Header.Get("If-Match"), `"`)
		if ifMatch != "" && s.PolicyValidator == "rejected" {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "If-Match is unsupported")
			return
		}
		if s.PolicyValidator != "ignored" && ifMatch != "" && ifMatch != strconv.Itoa(b.ETag) {
			writeErr(w, 412, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		var p qumulo.Policy
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, err.Error())
			return
		}
		b.Policy = &p
		b.ETag++
		w.WriteHeader(200)
	default:
		w.WriteHeader(405)
	}
}

func (s *Server) uploads(w http.ResponseWriter, r *http.Request, b *bucketState, rest []string) {
	if len(rest) == 0 {
		var list []qumulo.MultipartUpload
		for _, u := range b.Uploads {
			list = append(list, u)
		}
		writeJSON(w, 200, map[string]any{"uploads": list})
		return
	}
	id := rest[0]
	if r.Method == http.MethodDelete {
		delete(b.Uploads, id)
		if len(b.Uploads) == 0 {
			b.HasUploads = false
		}
		w.WriteHeader(200)
		return
	}
	w.WriteHeader(405)
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/users"), "/")
	switch {
	case id == "" && r.Method == http.MethodGet:
		var list []qumulo.LocalUser
		for _, u := range s.Users {
			list = append(list, u.LocalUser)
		}
		if s.BareUserList {
			if list == nil {
				list = []qumulo.LocalUser{}
			}
			writeJSON(w, 200, list)
		} else {
			writeJSON(w, 200, map[string]any{"users": list})
		}
	case id == "" && r.Method == http.MethodPost:
		var in struct {
			Name         string `json:"name"`
			Password     string `json:"password"`
			PrimaryGroup string `json:"primary_group"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if _, ok := s.Users[in.Name]; ok {
			writeErr(w, 409, qumulo.ErrClassAuthUserExists, "user exists")
			return
		}
		u := &userState{LocalUser: qumulo.LocalUser{ID: "uid-" + strconv.FormatInt(s.UserSeq.Add(1), 10) + "-" + in.Name, Name: in.Name, PrimaryGroup: in.PrimaryGroup}, Password: in.Password}
		s.Users[in.Name] = u
		writeJSON(w, 200, u.LocalUser)
	case id != "" && r.Method == http.MethodDelete:
		for name, u := range s.Users {
			if u.ID == id || name == id {
				if s.TombstoneDeletedKeys {
					for _, key := range u.Keys {
						k := key.AccessKey
						k.SecretAccessKey = ""
						s.tombstonedKeys = append(s.tombstonedKeys, k)
					}
				}
				delete(s.Users, name)
				w.WriteHeader(200)
				return
			}
		}
		writeErr(w, 404, qumulo.ErrClassAuthNoSuchUser, "no user")
	default:
		w.WriteHeader(405)
	}
}

func (s *Server) keys(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/s3/access-keys"), "/")
	switch {
	case id == "" && r.Method == http.MethodGet:
		user := r.URL.Query().Get("user")
		// Core 7.11 accepts ?user=auth_id:<id> and answers 404 for a bare auth_id.
		user = strings.TrimPrefix(user, "auth_id:")
		var entries []qumulo.AccessKey
		for _, u := range s.Users {
			// ?user= accepts an auth_id or a name.
			if user != "" && u.Name != user && u.ID != user {
				continue
			}
			for _, k := range u.Keys {
				pub := k.AccessKey
				pub.SecretAccessKey = "" // never retrievable again
				entries = append(entries, pub)
			}
		}
		for _, key := range s.tombstonedKeys {
			if user == "" || key.Owner.Name == user || key.Owner.AuthID == user {
				entries = append(entries, key)
			}
		}
		writeJSON(w, 200, map[string]any{"entries": entries})
	case id == "" && r.Method == http.MethodPost:
		var in struct {
			User qumulo.Identity `json:"user"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		var u *userState
		for _, cand := range s.Users {
			if (in.User.AuthID != "" && cand.ID == in.User.AuthID) || (in.User.Name != "" && cand.Name == in.User.Name) {
				u = cand
				break
			}
		}
		if u == nil {
			writeErr(w, 404, qumulo.ErrClassAuthNoSuchUser, "no user")
			return
		}
		if len(u.Keys) >= 2 {
			writeErr(w, 409, qumulo.ErrClassS3KeyLimit, "2 key limit")
			return
		}
		kid := "AKIA" + randHex(8)
		sec := "secret-" + randHex(16)
		k := storedKey{AccessKey: qumulo.AccessKey{
			AccessKeyID:     kid,
			SecretAccessKey: sec,
			Owner:           qumulo.Identity{Name: u.Name, AuthID: u.ID, Domain: "LOCAL"},
		}}
		u.Keys = append(u.Keys, k)
		writeJSON(w, 200, k.AccessKey)
	case id != "" && r.Method == http.MethodDelete:
		for i, key := range s.tombstonedKeys {
			if key.AccessKeyID == id {
				s.tombstonedKeys = append(s.tombstonedKeys[:i], s.tombstonedKeys[i+1:]...)
				w.WriteHeader(200)
				return
			}
		}
		for _, u := range s.Users {
			for i, k := range u.Keys {
				if k.AccessKeyID == id {
					u.Keys = append(u.Keys[:i], u.Keys[i+1:]...)
					w.WriteHeader(200)
					return
				}
			}
		}
		writeErr(w, 404, qumulo.ErrClassRESTNotFound, "no key")
	default:
		w.WriteHeader(405)
	}
}

func (s *Server) groups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	writeJSON(w, 200, []qumulo.LocalGroup{
		{ID: "513", Name: "Users"},
		{ID: "514", Name: "Guests"},
	})
}

func parseFileRef(r *http.Request) (path, suffix string) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/files/")
	for _, suf := range []string{"/info/attributes", "/info/acl", "/copy-chunk", "/aggregates/", "/entries/", "/entries", "/data", "/streams/", "/user-metadata/"} {
		if i := strings.LastIndex(rest, suf); i >= 0 && i+len(suf) == len(rest) {
			raw := rest[:i]
			if dec, err := url.PathUnescape(raw); err == nil {
				raw = dec
			}
			return "/" + strings.Trim(raw, "/"), suf
		}
	}
	return "/" + strings.Trim(rest, "/"), ""
}

func (s *Server) lookupFile(p string) (string, bool) {
	if id, ok := s.Files[p]; ok {
		return id, true
	}
	for path, fid := range s.Files {
		if strings.Trim(path, "/") == strings.Trim(p, "/") {
			return fid, true
		}
	}
	if p == "/" {
		return "fake-root", true
	}
	return "", false
}

func (s *Server) pathForID(id string) string {
	for p, fid := range s.Files {
		if fid == id {
			return p
		}
	}
	return ""
}

func (s *Server) files(w http.ResponseWriter, r *http.Request) {
	p, suffix := parseFileRef(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Snapshot file IDs continue to resolve against the frozen tree.
	if snapshot := r.URL.Query().Get("snapshot"); snapshot != "" {
		snapID, _ := strconv.Atoi(snapshot)
		raw := strings.TrimPrefix(r.URL.Path, "/v1/files/")
		if !strings.HasPrefix(raw, "/") {
			for filePath, node := range s.SnapshotTrees[snapID] {
				if node.ID == strings.TrimPrefix(p, "/") {
					p = filePath
					break
				}
			}
		}
	}
	// A leading slash in the decoded ref denotes a path. Bare refs denote
	// IDs, so a missing ID cannot resolve to a similarly named path.
	rawRef := strings.TrimPrefix(r.URL.Path, "/v1/files/")
	if !strings.HasPrefix(rawRef, "/") && !strings.Contains(strings.TrimPrefix(p, "/"), "/") {
		found := false
		if p == "/fake-root" {
			p = "/"
			found = true
		} else {
			for filePath, fid := range s.Files {
				if fid == strings.TrimPrefix(p, "/") {
					p = filePath
					found = true
					break
				}
			}
		}
		if !found && r.URL.Query().Get("snapshot") == "" {
			writeErr(w, 404, qumulo.ErrClassFSNoSuchEntry, "no file")
			return
		}
	}
	id, ok := s.lookupFile(p)
	if snapshot := r.URL.Query().Get("snapshot"); snapshot != "" {
		snapID, _ := strconv.Atoi(snapshot)
		node, found := s.SnapshotTrees[snapID][p]
		if found {
			id, ok = node.ID, true
		} else {
			ok = false
		}
	}
	if !ok {
		writeErr(w, 404, qumulo.ErrClassFSNoSuchEntry, "no file")
		return
	}
	fileType, body, meta := s.FileTypes[p], s.FileBodies[p], s.metadataFor(id)
	explicitACL := s.ACLs[p] != nil
	if snap := r.URL.Query().Get("snapshot"); snap != "" {
		if r.Method != http.MethodGet {
			w.WriteHeader(405)
			return
		}
		n, _ := strconv.Atoi(snap)
		node := s.SnapshotTrees[n][p]
		fileType, body, meta, explicitACL = node.Type, node.Body, node.Metadata, node.ExplicitACL
	}
	switch suffix {
	case "/entries/", "/entries":
		s.fileEntries(w, r, p, id)
		return
	case "/aggregates/":
		s.fileAggregates(w, r, p, id)
		return
	case "/copy-chunk":
		s.copyChunk(w, r, p)
		return
	case "/streams/":
		writeJSON(w, 200, []any{})
	case "/user-metadata/":
		writeJSON(w, 200, map[string]any{"entries": []any{}})
	case "/data":
		if fileType != "FS_FILE_TYPE_FILE" {
			w.WriteHeader(400)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if r.Header.Get("Accept") != "application/octet-stream" {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			if r.URL.Query().Has("offset") || r.URL.Query().Has("length") {
				offset, e1 := strconv.Atoi(r.URL.Query().Get("offset"))
				length, e2 := strconv.Atoi(r.URL.Query().Get("length"))
				if e1 != nil || e2 != nil || offset < 0 || length < 0 {
					w.WriteHeader(400)
					return
				}
				body = body[min(offset, len(body)):]
				body = body[:min(length, len(body))]
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
		case http.MethodPut:
			if r.Header.Get("Accept") != "application/json" {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			if r.Header.Get("Content-Type") != "application/octet-stream" {
				w.WriteHeader(415)
				return
			}
			s.FileData[id], _ = io.ReadAll(r.Body)
			s.FileBodies[p] = s.FileData[id]
			writeJSON(w, http.StatusOK, qumulo.FileAttributes{ID: id, Path: p, Name: path.Base(p), Type: fileType})
		default:
			w.WriteHeader(405)
		}
	case "/info/attributes":
		switch r.Method {
		case http.MethodGet:
			mode := s.Modes[p]
			if mode == "" {
				mode = "0755"
			}
			typ, body := s.FileTypes[p], s.FileBodies[p]
			if snapshot := r.URL.Query().Get("snapshot"); snapshot != "" {
				snapID, _ := strconv.Atoi(snapshot)
				node := s.SnapshotTrees[snapID][p]
				typ, body, mode = node.Type, node.Body, node.Mode
			}
			if typ == "" {
				typ = qumulo.FileTypeDirectory
			}
			var lock map[string]bool
			if r.URL.Query().Get("retrieve-file-lock") == "true" {
				lock = map[string]bool{"legal_hold": false}
			}
			writeJSON(w, 200, struct {
				qumulo.FileAttributes
				Lock     map[string]bool `json:"lock,omitempty"`
				Group    string          `json:"group"`
				Access   string          `json:"access_time"`
				Modified string          `json:"modification_time"`
				Created  string          `json:"creation_time"`
				Links    int             `json:"num_links"`
				Extended map[string]bool `json:"extended_attributes"`
			}{qumulo.FileAttributes{ID: id, Path: p, Name: path.Base(p), Type: typ, Mode: mode, Size: strconv.Itoa(len(body)), Owner: meta.Owner}, lock, meta.Group, meta.Access, meta.Modified, meta.Created, 1, map[string]bool{"hidden": false}})
		case http.MethodPatch:
			in := struct {
				Mode string `json:"mode"`
				fakeMetadata
			}{fakeMetadata: meta}
			_ = json.NewDecoder(r.Body).Decode(&in)
			s.fileMetadata[id] = in.fakeMetadata
			if in.Mode != "" {
				s.Modes[p] = in.Mode
			}
			writeJSON(w, 200, qumulo.FileAttributes{ID: id, Path: p, Mode: s.Modes[p]})
		default:
			w.WriteHeader(405)
		}
	case "/info/acl":
		switch r.Method {
		case http.MethodGet:
			if s.FailACLGet {
				writeErr(w, 500, "internal_error", "injected ACL GET failure")
				return
			}
			acl := s.ACLs[p]
			if acl == nil {
				acl = &qumulo.ACL{Control: []string{"PRESENT"}, ACES: []qumulo.ACE{}}
			}
			writeJSON(w, 200, map[string]any{"generated": !explicitACL, "acl": acl})
		case http.MethodPut:
			if s.ACLConflictN.Add(-1) >= 0 {
				writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "injected ACL conflict")
				return
			}
			if s.FailACLPut {
				writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "injected ACL PUT failure")
				return
			}
			// Core 7.9.2.2 lock: every ACE must carry a "flags" field —
			// omitting it fails the whole aces array with decode_error.
			var raw struct {
				ACES []map[string]json.RawMessage `json:"aces"`
			}
			body, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(body, &raw); err != nil {
				writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, err.Error())
				return
			}
			for _, ace := range raw.ACES {
				if _, ok := ace["flags"]; !ok {
					writeErr(w, 400, "decode_error", "value for field 'aces' could not be parsed")
					return
				}
			}
			var acl qumulo.ACL
			if err := json.Unmarshal(body, &acl); err != nil {
				writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, err.Error())
				return
			}
			cp := acl
			s.ACLs[p] = &cp
			w.WriteHeader(200)
		default:
			w.WriteHeader(405)
		}
	case "":
		if r.Method != http.MethodDelete {
			writeJSON(w, 200, qumulo.FileAttributes{ID: id, Path: p})
			return
		}
		if p == "/" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "cannot delete root")
			return
		}
		for filePath := range s.Files {
			if strings.HasPrefix(filePath, strings.TrimRight(p, "/")+"/") {
				writeErr(w, http.StatusConflict, qumulo.ErrClassFSDirNotEmpty, "directory not empty")
				return
			}
		}
		delete(s.Files, p)
		delete(s.FileData, id)
		delete(s.fileMetadata, id)
		delete(s.FileTypes, p)
		delete(s.FileBodies, p)
		delete(s.fileVerifiers, p)
		delete(s.Modes, p)
		delete(s.ACLs, p)
		w.WriteHeader(http.StatusOK)
	default:
		writeJSON(w, 200, qumulo.FileAttributes{ID: id, Path: p})
	}
}

// fileAggregates uses logical byte counts as a deterministic approximation of
// Core's physical capacity usage; real metadata and allocation remain a live gate.
func (s *Server) fileAggregates(w http.ResponseWriter, r *http.Request, root, id string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	max := 1000
	if value := r.URL.Query().Get("max-entries"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid max-entries")
			return
		}
		max = n
	}
	nodes := s.liveNodes()
	if value := r.URL.Query().Get("snapshot"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n <= 0 {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid snapshot")
			return
		}
		var ok bool
		nodes, ok = s.SnapshotTrees[n]
		if !ok {
			writeErr(w, 404, qumulo.ErrClassRESTNotFound, "snapshot missing")
			return
		}
	}
	type totals struct{ bytes, files, directories, symlinks, other int }
	aggregate := func(base string) totals {
		var v totals
		for p, node := range nodes {
			if p != base && !strings.HasPrefix(p, strings.TrimRight(base, "/")+"/") {
				continue
			}
			switch node.Type {
			case qumulo.FileTypeFile:
				v.files++
				v.bytes += len(node.Body)
			case qumulo.FileTypeDirectory:
				v.directories++
			case qumulo.FileTypeSymlink:
				v.symlinks++
			default:
				v.other++
			}
		}
		return v
	}
	var children []string
	for p := range nodes {
		if p != root && pathParent(p) == root {
			children = append(children, p)
		}
	}
	sort.Strings(children)
	if len(children) > max {
		children = children[:max]
	}
	files := make([]map[string]any, 0, len(children))
	for _, p := range children {
		node, v := nodes[p], aggregate(p)
		files = append(files, map[string]any{"name": node.Name, "id": node.ID, "type": node.Type, "capacity_usage": strconv.Itoa(v.bytes), "data_usage": strconv.Itoa(v.bytes), "meta_usage": "0", "num_files": strconv.Itoa(v.files), "num_directories": strconv.Itoa(v.directories), "num_symlinks": strconv.Itoa(v.symlinks), "num_other_objects": strconv.Itoa(v.other)})
	}
	v := aggregate(root)
	writeJSON(w, 200, map[string]any{"path": root, "id": id, "files": files, "total_capacity": strconv.Itoa(v.bytes), "total_data": strconv.Itoa(v.bytes), "total_meta": "0", "total_files": strconv.Itoa(v.files), "total_directories": strconv.Itoa(v.directories), "total_symlinks": strconv.Itoa(v.symlinks), "total_other_objects": strconv.Itoa(v.other), "total_named_stream_data": "0", "total_named_streams": "0"})
}

func (s *Server) fileEntries(w http.ResponseWriter, r *http.Request, parent, parentID string) {
	switch r.Method {
	case http.MethodGet:
		snap := r.URL.Query().Get("snapshot")
		nodes := s.liveNodes()
		if snap != "" {
			id, err := strconv.Atoi(snap)
			if err != nil {
				writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid snapshot")
				return
			}
			tree, ok := s.SnapshotTrees[id]
			if !ok {
				writeErr(w, 404, qumulo.ErrClassRESTNotFound, "snapshot missing")
				return
			}
			nodes = tree
		}
		var files []qumulo.DirectoryEntry
		for p, node := range nodes {
			if pathParent(p) != parent {
				continue
			}
			files = append(files, qumulo.DirectoryEntry{
				Path: node.Path, Name: node.Name, Type: node.Type, ID: node.ID, Mode: node.Mode, Size: strconv.Itoa(len(node.Body)),
			})
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
		total := len(files)
		start := 0
		if cursor := r.URL.Query().Get("after"); cursor != "" {
			start, _ = strconv.Atoi(cursor)
		}
		if start < 0 || start > total {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid cursor")
			return
		}
		end := total
		if s.DirectoryPageSize > 0 && end > start+s.DirectoryPageSize {
			end = start + s.DirectoryPageSize
		}
		if limit, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && limit > 0 && end > start+limit {
			end = start + limit
		}
		if s.DirectoryShortReply && end > start {
			end--
		}
		response := map[string]any{"path": parent, "id": parentID, "child_count": total, "files": files[start:end], "file_acls": nil}
		if end < total && !s.DirectoryMissingPaging && !s.DirectoryShortReply {
			response["paging"] = map[string]any{"next": "?after=" + strconv.Itoa(end)}
		}
		writeJSON(w, 200, response)
	case http.MethodPost:
		var in struct {
			Name     string `json:"name"`
			Action   string `json:"action"`
			Verifier string `json:"verifier"`
			OldPath  string `json:"old_path"`
			Clobber  *bool  `json:"clobber"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || (in.Action != "CREATE_DIRECTORY" && in.Action != "CREATE_FILE" && in.Action != "RENAME") || in.Name == "" || in.Name == "." || in.Name == ".." || strings.ContainsAny(in.Name, "/\\\x00\r\n") {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid entry request")
			return
		}
		if in.Action == "CREATE_FILE" && r.Header.Get("Content-Type") != "application/json" {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "file create requires JSON")
			return
		}
		child := parent
		if parent == "/" {
			child = "/" + in.Name
		} else {
			child = strings.TrimRight(parent, "/") + "/" + in.Name
		}
		if existing, exists := s.lookupFile(child); exists {
			if in.Action == "CREATE_FILE" && in.Verifier != "" && in.Verifier != "0" && s.fileVerifiers[child] == in.Verifier {
				writeJSON(w, 200, qumulo.FileAttributes{ID: existing, Path: child, Name: in.Name, Type: qumulo.FileTypeFile, Mode: s.Modes[child]})
				return
			}
			writeErr(w, 409, qumulo.ErrClassFSEntryExists, "exists")
			return
		}
		if in.Action == "RENAME" {
			if in.Clobber == nil || *in.Clobber || !path.IsAbs(in.OldPath) || path.Clean(in.OldPath) != in.OldPath || strings.HasPrefix(child, in.OldPath+"/") {
				writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid exclusive rename")
				return
			}
			if _, ok := s.Files[in.OldPath]; !ok {
				writeErr(w, 404, qumulo.ErrClassFSNoSuchEntry, "source gone")
				return
			}
			for old := range s.Files {
				if old != in.OldPath && !strings.HasPrefix(old, in.OldPath+"/") {
					continue
				}
				next := child + strings.TrimPrefix(old, in.OldPath)
				moveFileKey(s.Files, old, next)
				moveFileKey(s.FileBodies, old, next)
				moveFileKey(s.FileTypes, old, next)
				moveFileKey(s.fileVerifiers, old, next)
				moveFileKey(s.Modes, old, next)
				moveFileKey(s.ACLs, old, next)
			}
			writeJSON(w, 200, qumulo.FileAttributes{ID: s.Files[child], Path: child, Name: in.Name, Type: s.FileTypes[child]})
			return
		}
		var id string
		for {
			s.fileSeq++
			id = "fake-dir-" + strconv.FormatUint(s.fileSeq, 10)
			unique := true
			for _, existing := range s.Files {
				if existing == id {
					unique = false
					break
				}
			}
			if unique {
				break
			}
		}
		typ := qumulo.FileTypeDirectory
		if in.Action == "CREATE_FILE" {
			typ = qumulo.FileTypeFile
			s.FileBodies[child] = []byte{}
			s.FileData[id] = s.FileBodies[child]
			if in.Verifier != "" && in.Verifier != "0" {
				s.fileVerifiers[child] = in.Verifier
			}
		}
		s.Files[child] = id
		s.FileTypes[child] = typ
		s.Modes[child] = "0755"
		writeJSON(w, 200, qumulo.FileAttributes{ID: id, Path: child, Name: in.Name, Mode: "0755", Type: typ})
	default:
		w.WriteHeader(405)
	}
}

func (s *Server) copyChunk(w http.ResponseWriter, r *http.Request, dest string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	if s.FailCopy {
		writeErr(w, 500, "internal_error", "injected copy failure")
		return
	}
	var in struct {
		SourceID       string `json:"source_id"`
		SourcePath     string `json:"source_path"`
		SourceSnapshot int    `json:"source_snapshot"`
		SourceOffset   string `json:"source_offset"`
		TargetOffset   string `json:"target_offset"`
		Length         string `json:"length"`
		SourceStreamID string `json:"source_stream_id"`
		SourceETag     string `json:"source_etag"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil || (in.SourceID == "") == (in.SourcePath == "") {
		writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid source")
		return
	}
	srcPath := in.SourcePath
	tree := s.SnapshotTrees[in.SourceSnapshot]
	if in.SourceID != "" {
		if in.SourceSnapshot != 0 {
			for p, node := range tree {
				if node.ID == in.SourceID {
					srcPath = p
					break
				}
			}
		} else {
			srcPath = s.pathForID(in.SourceID)
		}
	}
	var body []byte
	if in.SourceSnapshot != 0 {
		node, ok := tree[srcPath]
		if !ok {
			writeErr(w, 404, qumulo.ErrClassFSNoSuchEntry, "snapshot source missing")
			return
		}
		body = node.Body
	} else {
		body = s.FileBodies[srcPath]
	}
	parse := func(v string, d int) (int, error) {
		if v == "" {
			return d, nil
		}
		n, e := strconv.Atoi(v)
		if e != nil || n < 0 {
			return 0, fmt.Errorf("invalid offset")
		}
		return n, nil
	}
	from, e1 := parse(in.SourceOffset, 0)
	to, e2 := parse(in.TargetOffset, 0)
	length, e3 := parse(in.Length, len(body)-from)
	if e1 != nil || e2 != nil || e3 != nil || from > len(body) || to > len(s.FileBodies[dest]) {
		writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid range")
		return
	}
	// The 7.11 schema permits replaying the response as the remaining
	// request. This fake echoes and requires these validators on subsequent
	// chunks; whether Core echoes them still requires live qualification.
	if from > 0 && (in.SourceStreamID != "default" || in.SourceETag != "frozen") {
		writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "missing continuation validators")
		return
	}
	count := length
	if count > len(body)-from {
		count = len(body) - from
	}
	if s.CopyChunkSize > 0 && count > s.CopyChunkSize {
		count = s.CopyChunkSize
	}
	if s.CopyStall {
		count = 0
	}
	dst := s.FileBodies[dest]
	if len(dst) < to+count {
		dst = append(dst, make([]byte, to+count-len(dst))...)
	}
	copy(dst[to:to+count], body[from:from+count])
	if s.CorruptLastCopyByte && count > 0 && count == length {
		dst[to+count-1] ^= 1
	}
	s.FileBodies[dest] = dst
	s.FileData[s.Files[dest]] = dst
	if s.CopyEmptyReply {
		writeJSON(w, 200, map[string]any{})
		return
	}
	response := map[string]any{"source_snapshot": in.SourceSnapshot, "source_offset": strconv.Itoa(from + count), "target_offset": strconv.Itoa(to + count), "length": strconv.Itoa(length - count), "source_stream_id": "default", "source_etag": "frozen"}
	if in.SourceID != "" {
		response["source_id"] = in.SourceID
	} else {
		response["source_path"] = in.SourcePath
	}
	writeJSON(w, 200, response)
}

func (s *Server) liveNodes() map[string]fakeNode {
	out := map[string]fakeNode{}
	for p, id := range s.Files {
		name := p
		if i := strings.LastIndex(p, "/"); i >= 0 {
			name = p[i+1:]
			if name == "" {
				name = "/"
			}
		}
		typ := s.FileTypes[p]
		if typ == "" {
			typ = qumulo.FileTypeDirectory
		}
		out[p] = fakeNode{ID: id, Path: p, Name: name, Type: typ, Mode: s.Modes[p], Body: s.FileBodies[p], Metadata: s.metadataFor(id), ExplicitACL: s.ACLs[p] != nil}
	}
	return out
}

func pathParent(p string) string {
	p = strings.TrimRight(p, "/")
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

func (s *Server) snapshots(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rest := strings.TrimPrefix(r.URL.Path, "/v3/snapshots/")
	switch {
	case rest == "" && r.Method == http.MethodGet:
		if filter := r.URL.Query().Get("filter"); filter != "all" && filter != "exclude_in_delete" && filter != "only_in_delete" {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "filter is required")
			return
		}
		if s.FailSnapshotList {
			writeErr(w, 500, "internal_error", "injected list failure")
			return
		}
		entries := make([]qumulo.Snapshot, 0)
		for _, snap := range s.Snapshots {
			filter := r.URL.Query().Get("filter")
			if (filter == "exclude_in_delete" && snap.InDelete) || (filter == "only_in_delete" && !snap.InDelete) {
				continue
			}
			entries = append(entries, snap)
		}
		writeJSON(w, 200, map[string]any{"entries": entries})
	case rest == "" && r.Method == http.MethodPost:
		var in struct {
			NameSuffix   string  `json:"name_suffix"`
			SourceFileID string  `json:"source_file_id"`
			Expiration   *string `json:"expiration"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.SourceFileID == "" || in.NameSuffix == "" || (in.Expiration == nil || *in.Expiration != "") {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid snapshot create")
			return
		}
		id := int(s.snapshotSeq.Add(1))
		srcPath := s.pathForID(in.SourceFileID)
		if srcPath == "" {
			writeErr(w, 404, qumulo.ErrClassFSNoSuchEntry, "source directory not found")
			return
		}
		var snap qumulo.Snapshot
		_ = json.Unmarshal([]byte(fmt.Sprintf(
			`{"id":%d,"name":%q,"timestamp":"2026-08-17T00:00:00Z","source_file_id":%q}`,
			id, strconv.Itoa(id)+"_"+in.NameSuffix, in.SourceFileID,
		)), &snap)
		s.Snapshots = append(s.Snapshots, snap)
		s.SnapshotTrees[id] = s.cloneSubtree(srcPath)
		writeJSON(w, 200, snap)
	case rest != "" && r.Method == http.MethodGet:
		id, err := strconv.Atoi(strings.Trim(rest, "/"))
		if err != nil {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid id")
			return
		}
		for i, snap := range s.Snapshots {
			if snap.IDString() == strconv.Itoa(id) {
				if snap.InDelete {
					if s.snapshotDeleteRemaining[id] <= 0 {
						s.Snapshots = append(s.Snapshots[:i], s.Snapshots[i+1:]...)
						delete(s.SnapshotTrees, id)
						delete(s.snapshotDeleteRemaining, id)
						break
					}
					s.snapshotDeleteRemaining[id]--
				}
				writeJSON(w, 200, snap)
				return
			}
		}
		writeErr(w, 404, qumulo.ErrClassRESTNotFound, "snapshot not found")
	case rest != "" && r.Method == http.MethodDelete:
		id, err := strconv.Atoi(strings.Trim(rest, "/"))
		if err != nil {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid id")
			return
		}
		for i := range s.Snapshots {
			if s.Snapshots[i].IDString() == strconv.Itoa(id) {
				if !s.Snapshots[i].InDelete {
					s.Snapshots[i].InDelete = true
					s.snapshotDeleteRemaining[id] = s.SnapshotDeletePolls
				}
				writeJSON(w, 202, s.Snapshots[i])
				return
			}
		}
		writeErr(w, 404, qumulo.ErrClassRESTNotFound, "snapshot not found")
	default:
		w.WriteHeader(405)
	}
}

func (s *Server) cloneSubtree(root string) map[string]fakeNode {
	out := map[string]fakeNode{}
	for p, node := range s.liveNodes() {
		if p == root || strings.HasPrefix(p, strings.TrimRight(root, "/")+"/") {
			cp := node
			if node.Body != nil {
				cp.Body = append([]byte(nil), node.Body...)
			}
			out[p] = cp
		}
	}
	return out
}

func (s *Server) SeedFile(path, typ string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Files[path] == "" {
		s.fileSeq++
		s.Files[path] = "fake-dir-" + strconv.FormatUint(s.fileSeq, 10)
	}
	s.FileTypes[path] = typ
	if typ == qumulo.FileTypeFile {
		s.FileBodies[path] = append([]byte(nil), body...)
		s.FileData[s.Files[path]] = s.FileBodies[path]
	}
	if s.Modes[path] == "" {
		s.Modes[path] = "0644"
	}
}

func (s *Server) quotas(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/files/quotas"), "/")
	switch r.Method {
	case http.MethodGet:
		limit, ok := s.Quota[id]
		if !ok {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "quota not found")
			return
		}
		writeJSON(w, http.StatusOK, qumulo.Quota{ID: id, Limit: limit})
	case http.MethodPost:
		var q qumulo.Quota
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.ID == "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid quota")
			return
		}
		if _, exists := s.Quota[q.ID]; exists {
			writeErr(w, http.StatusConflict, qumulo.ErrClassQuotaExists, "quota exists")
			return
		}
		s.Quota[q.ID] = q.Limit
		writeJSON(w, http.StatusOK, q)
	case http.MethodPut:
		if s.QuotaConflictN.Add(-1) >= 0 {
			writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "injected quota conflict")
			return
		}
		if _, exists := s.Quota[id]; !exists {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "quota not found")
			return
		}
		var q qumulo.Quota
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid quota")
			return
		}
		q.ID = id
		s.Quota[id] = q.Limit
		writeJSON(w, http.StatusOK, q)
	case http.MethodDelete:
		delete(s.Quota, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) treeDelete(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/tree-delete/jobs/")
	switch {
	case r.Method == http.MethodPost && rest == "":
		s.createTreeDelete(w, r)
	case r.Method == http.MethodGet && rest != "":
		id, err := url.PathUnescape(rest)
		if err != nil || id == "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid tree-delete job ID")
			return
		}
		s.getTreeDelete(w, id)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) createTreeDelete(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.ID) == "" {
		writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid tree-delete job")
		return
	}
	if s.FailTreeDeleteN.Add(-1) >= 0 {
		writeErr(w, http.StatusServiceUnavailable, "internal_error", "injected tree-delete failure")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.treeDeleteJobs[in.ID]; exists {
		writeErr(w, http.StatusConflict, qumulo.ErrClassFSEntryExists, "tree-delete job already exists")
		return
	}
	targetExists := false
	for _, fid := range s.Files {
		if fid == in.ID {
			targetExists = true
			break
		}
	}
	if !targetExists {
		writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "tree-delete target not found")
		return
	}

	state := &treeDeleteState{remainingPolls: s.TreeDeletePolls}
	if s.TreeDeleteError != "" {
		message := s.TreeDeleteError
		state.lastErrorMessage = &message
	}
	s.TreeJobs = append(s.TreeJobs, in.ID)
	s.treeDeleteJobs[in.ID] = state
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) getTreeDelete(w http.ResponseWriter, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, exists := s.treeDeleteJobs[id]
	if !exists {
		writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "tree-delete job not found")
		return
	}
	if state.lastErrorMessage != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"id":                 id,
			"status":             "ABORTED",
			"aborted":            true,
			"last_error_message": *state.lastErrorMessage,
		})
		return
	}
	if state.remainingPolls > 0 {
		state.remainingPolls--
		writeJSON(w, http.StatusOK, map[string]any{
			"id":                 id,
			"status":             "RUNNING",
			"last_error_message": nil,
		})
		return
	}

	delete(s.treeDeleteJobs, id)
	target := ""
	for path, fid := range s.Files {
		if fid == id {
			target = path
			break
		}
	}
	if target != "" {
		prefix := strings.TrimRight(target, "/") + "/"
		for path, fid := range s.Files {
			if path == target || strings.HasPrefix(path, prefix) {
				delete(s.Files, path)
				delete(s.FileData, fid)
				delete(s.fileMetadata, fid)
				delete(s.FileTypes, path)
				delete(s.FileBodies, path)
				delete(s.fileVerifiers, path)
				delete(s.Modes, path)
				delete(s.ACLs, path)
				delete(s.Quota, fid)
			}
		}
	}
	writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "tree-delete job finished")
}

func (s *Server) SeedUpload(bucket, uploadID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.Buckets[bucket]; ok {
		b.Uploads[uploadID] = qumulo.MultipartUpload{UploadID: uploadID, Key: "part"}
		b.HasUploads = true
	}
}

func (s *Server) MarkNotEmpty(bucket string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.Buckets[bucket]; ok {
		b.NotEmpty = true
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, class, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(qumulo.APIError{
		ErrorClass:  class,
		Description: desc,
		UserVisible: true,
	})
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

var _ = io.EOF

func moveFileKey[T any](values map[string]T, old, next string) {
	if v, ok := values[old]; ok {
		values[next] = v
		delete(values, old)
	}
}
