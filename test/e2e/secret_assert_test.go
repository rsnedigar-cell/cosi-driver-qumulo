package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
)

// assertBucketInfo validates the BucketInfo JSON stored in the Secret, not a
// locally constructed representation. Never include credential values in errors.
func assertBucketInfo(raw []byte) error {
	var doc struct {
		Spec struct {
			BucketName         string                     `json:"bucketName"`
			AuthenticationType string                     `json:"authenticationType"`
			Protocols          []string                   `json:"protocols"`
			SecretS3           map[string]json.RawMessage `json:"secretS3"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("invalid BucketInfo JSON")
	}
	if doc.Spec.BucketName == "" || doc.Spec.AuthenticationType != "Key" {
		return fmt.Errorf("BucketInfo must have a bucket name and authenticationType Key")
	}
	foundS3 := false
	for _, protocol := range doc.Spec.Protocols {
		if protocol == "s3" {
			foundS3 = true
		}
	}
	if !foundS3 {
		return fmt.Errorf("BucketInfo does not list the s3 protocol")
	}
	for _, key := range []string{naming.SecretAccessKeyID, naming.SecretAccessSecretKey, naming.SecretEndpoint, naming.SecretRegion} {
		var value string
		if json.Unmarshal(doc.Spec.SecretS3[key], &value) != nil || value == "" {
			return fmt.Errorf("BucketInfo secretS3 field %s is missing or empty", key)
		}
	}
	return nil
}

func TestBucketInfoKeyContract(t *testing.T) {
	valid := []byte(`{"spec":{"bucketName":"photos","authenticationType":"Key","protocols":["s3"],"secretS3":{"accessKeyID":"example","accessSecretKey":"example","endpoint":"https://qumulo.example:9000","region":"us-east-1"}}}`)
	if err := assertBucketInfo(valid); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"spec":{"bucketName":"photos","authenticationType":"KEY"}}`,
		`{"spec":{"bucketName":"photos","authenticationType":"Key","protocols":["s3"],"secretS3":{}}}`,
		`not-json`,
	} {
		if err := assertBucketInfo([]byte(raw)); err == nil {
			t.Fatal("invalid BucketInfo accepted")
		}
	}
}

// Set COSI_BUCKET_INFO_FILE to a file containing the decoded BucketInfo Secret
// value captured by a deployment harness. Credentials are never logged.
func TestDeployedBucketInfo(t *testing.T) {
	path := os.Getenv("COSI_BUCKET_INFO_FILE")
	if path == "" {
		t.Skip("COSI_BUCKET_INFO_FILE not set; no deployed Secret supplied")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read deployed BucketInfo: %v", err)
	}
	if err := assertBucketInfo(raw); err != nil {
		t.Fatal(err)
	}
}
