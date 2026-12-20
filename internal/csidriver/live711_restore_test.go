package csidriver

import (
	"encoding/json"
	"testing"
)

func TestRestoreOverlapIgnoresOnlyClusterRootExports(t *testing.T) {
	for _, tc := range []struct {
		final, existing string
		want            bool
	}{
		{"/k8s/vol", "/", false},
		{"/k8s/vol", "", true},
		{"/k8s-volumes/nfs/pvc", "/", false},
		{"/", "/", true},
		{"/k8s/vol", "/k8s", true},
		{"/k8s/vol", "/k8s/vol", false},
		{"/k8s/vol", "/k8s/vol/sub", true},
		{"/k8s/vol", "/k8s/other", false},
		{"/k8s/vol", "/k8s/vol-2", false},
		{"/k8s/vol", "relative", true},
	} {
		if got := restoreOverlap(tc.final, tc.existing); got != tc.want {
			t.Errorf("restoreOverlap(%q, %q)=%v want %v", tc.final, tc.existing, got, tc.want)
		}
	}
}

func aclFrom(t *testing.T, s string) restoreACL {
	t.Helper()
	var a restoreACL
	if err := json.Unmarshal([]byte(s), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPosixEquivalentACLCore711(t *testing.T) {
	file644 := `{"generated":false,"acl":{"control":["PRESENT"],"posix_special_permissions":[],"aces":[{"type":"ALLOWED","flags":[],"trustee":"500","rights":["READ","READ_EA","READ_ATTR","READ_ACL","WRITE_EA","WRITE_ATTR","MODIFY","EXTEND","DELETE_CHILD","SYNCHRONIZE"]},{"type":"ALLOWED","flags":[],"trustee":"513","rights":["READ","READ_EA","READ_ATTR","READ_ACL","SYNCHRONIZE"]},{"type":"ALLOWED","flags":[],"trustee":"8589934592","rights":["READ","READ_EA","READ_ATTR","READ_ACL","SYNCHRONIZE"]}]}}`
	meta := restoreMetadata{Type: restoreFileTypeFile, Mode: "0644", Owner: "500", Group: "513"}
	if !posixEquivalentACL(aclFrom(t, file644), meta) {
		t.Fatal("ordinary 0644 file ACL rejected")
	}
	dir000 := restoreMetadata{Type: restoreFileTypeDirectory, Mode: "0000", Owner: "500", Group: "513"}
	if !posixEquivalentACL(aclFrom(t, `{"generated":false,"acl":{"control":["PRESENT"],"posix_special_permissions":[],"aces":[]}}`), dir000) {
		t.Fatal("mode 0000 ACL rejected")
	}
	deny := restoreMetadata{Type: restoreFileTypeFile, Mode: "0020", Owner: "500", Group: "513"}
	if !posixEquivalentACL(aclFrom(t, `{"generated":false,"acl":{"control":["PRESENT"],"posix_special_permissions":[],"aces":[{"type":"DENIED","flags":[],"trustee":"500","rights":["READ_ATTR","WRITE_EA","WRITE_ATTR","MODIFY","EXTEND","DELETE_CHILD","SYNCHRONIZE"]},{"type":"ALLOWED","flags":[],"trustee":"513","rights":["READ_ATTR","WRITE_EA","WRITE_ATTR","MODIFY","EXTEND","DELETE_CHILD","SYNCHRONIZE"]}]}}`), deny) {
		t.Fatal("mode 0020 POSIX ACL with owner deny rejected")
	}
	custom := `{"generated":false,"acl":{"control":["PRESENT"],"posix_special_permissions":[],"aces":[{"type":"ALLOWED","flags":[],"trustee":"500","rights":["READ","READ_EA","READ_ATTR","READ_ACL","WRITE_EA","WRITE_ATTR","MODIFY","EXTEND","DELETE_CHILD","SYNCHRONIZE"]},{"type":"ALLOWED","flags":[],"trustee":"513","rights":["READ","READ_EA","READ_ATTR","READ_ACL","SYNCHRONIZE"]},{"type":"ALLOWED","flags":[],"trustee":"8589934592","rights":["READ","READ_EA","READ_ATTR","READ_ACL","SYNCHRONIZE"]},{"type":"ALLOWED","flags":[],"trustee":"501","rights":["READ"]}]}}`
	if posixEquivalentACL(aclFrom(t, custom), meta) {
		t.Fatal("custom ACL with an extra trustee accepted")
	}
	if posixEquivalentACL(aclFrom(t, `{"generated":false,"acl":{}}`), meta) {
		t.Fatal("empty ACL accepted")
	}
	inherit := `{"generated":false,"acl":{"control":["PRESENT"],"posix_special_permissions":[],"aces":[{"type":"ALLOWED","flags":["OBJECT_INHERIT"],"trustee":"500","rights":["READ","READ_EA","READ_ATTR","READ_ACL","WRITE_EA","WRITE_ATTR","MODIFY","EXTEND","DELETE_CHILD","SYNCHRONIZE"]},{"type":"ALLOWED","flags":[],"trustee":"513","rights":["READ","READ_EA","READ_ATTR","READ_ACL","SYNCHRONIZE"]},{"type":"ALLOWED","flags":[],"trustee":"8589934592","rights":["READ","READ_EA","READ_ATTR","READ_ACL","SYNCHRONIZE"]}]}}`
	if posixEquivalentACL(aclFrom(t, inherit), meta) {
		t.Fatal("ACL with inheritance flags accepted")
	}
	wrongMode := meta
	wrongMode.Mode = "0600"
	if posixEquivalentACL(aclFrom(t, file644), wrongMode) {
		t.Fatal("ACL that does not match the mode accepted")
	}
	protected := `{"generated":false,"acl":{"control":["PRESENT","PROTECTED"],"posix_special_permissions":[],"aces":[]}}`
	if posixEquivalentACL(aclFrom(t, protected), dir000) {
		t.Fatal("protected ACL accepted")
	}
}

func TestSameRestoreACLDetectsDifferences(t *testing.T) {
	a := aclFrom(t, `{"acl":{"control":["PRESENT"],"aces":[{"type":"ALLOWED","trustee":"500","rights":["READ"]}]}}`)
	b := aclFrom(t, `{"acl":{"control":["PRESENT"],"aces":[{"type":"ALLOWED","trustee":"500","rights":["READ","WRITE_EA"]}]}}`)
	if !sameRestoreACL(a, a) || sameRestoreACL(a, b) {
		t.Fatal("ACL comparison is wrong")
	}
}

func TestEmptyCopyReply(t *testing.T) {
	if !emptyCopyReply(copyChunkBody{}) {
		t.Fatal("null reply not recognized")
	}
	if emptyCopyReply(copyChunkBody{SourceOffset: "5"}) || emptyCopyReply(copyChunkBody{Length: "0"}) {
		t.Fatal("partial reply treated as empty")
	}
}
