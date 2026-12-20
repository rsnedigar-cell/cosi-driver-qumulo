package fakequmulo

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Keep JSON fields, including fields the current client does not model, so a
// description-only PATCH cannot accidentally erase a restriction such as TLS.
type fileProtocolResource struct {
	fields  map[string]json.RawMessage
	version int
}

func (s *Server) nfsExports(w http.ResponseWriter, r *http.Request) {
	s.fileProtocol(w, r, "/v2/nfs/exports/", "export_path", s.Exports)
}

func (s *Server) smbShares(w http.ResponseWriter, r *http.Request) {
	s.fileProtocol(w, r, "/v2/smb/shares/", "share_name", s.Shares)
}

func protocolString(fields map[string]json.RawMessage, key string) string {
	var value string
	_ = json.Unmarshal(fields[key], &value)
	return value
}

func (s *Server) fileProtocol(w http.ResponseWriter, r *http.Request, prefix, nameKey string, resources map[string]*fileProtocolResource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := strings.TrimPrefix(r.URL.Path, prefix)
	if ref == "" && r.Method == http.MethodGet {
		ids := make([]string, 0, len(resources))
		for id := range resources {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		list := make([]map[string]json.RawMessage, 0, len(ids))
		for _, id := range ids {
			list = append(list, resources[id].fields)
		}
		writeJSON(w, http.StatusOK, list)
		return
	}
	if ref == "" && r.Method == http.MethodPost {
		var fields map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&fields); err != nil || protocolString(fields, nameKey) == "" || protocolString(fields, "fs_path") == "" {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "name and fs_path are required")
			return
		}
		for _, resource := range resources {
			if protocolString(resource.fields, nameKey) == protocolString(fields, nameKey) {
				writeErr(w, 409, qumulo.ErrClassRESTInvalidRequest, "resource already exists")
				return
			}
		}
		s.fileProtocolSeq++
		id := strconv.FormatInt(s.fileProtocolSeq, 10)
		fields["id"], _ = json.Marshal(id)
		resources[id] = &fileProtocolResource{fields: fields, version: 1}
		w.Header().Set("ETag", `"1"`)
		writeJSON(w, 200, fields)
		return
	}
	id := ref
	resource := resources[id]
	if resource == nil {
		for candidate, value := range resources {
			if protocolString(value.fields, nameKey) == ref {
				id, resource = candidate, value
				break
			}
		}
	}
	if resource == nil {
		writeErr(w, 404, qumulo.ErrClassRESTInvalidRequest, "resource not found")
		return
	}
	etag := `"` + strconv.Itoa(resource.version) + `"`
	if match := r.Header.Get("If-Match"); match != "" && match != etag {
		writeErr(w, 412, qumulo.ErrClassRESTInvalidRequest, "etag mismatch")
		return
	}
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("ETag", etag)
		writeJSON(w, 200, resource.fields)
	case http.MethodPatch, http.MethodPut:
		var updates map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&updates); err != nil || updates == nil {
			writeErr(w, 400, qumulo.ErrClassRESTInvalidRequest, "invalid body")
			return
		}
		if r.Method == http.MethodPut {
			resource.fields = make(map[string]json.RawMessage)
		}
		for key, value := range updates {
			if key != "id" {
				resource.fields[key] = value
			}
		}
		resource.fields["id"], _ = json.Marshal(id)
		resource.version++
		w.Header().Set("ETag", `"`+strconv.Itoa(resource.version)+`"`)
		writeJSON(w, 200, resource.fields)
	case http.MethodDelete:
		delete(resources, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
