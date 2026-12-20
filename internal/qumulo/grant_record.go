package qumulo

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
)

// ErrGrantRecord means the credential cannot be safely recovered. Never
// rotate on unreadable storage, missing key material or failed authentication.
var ErrGrantRecord = errors.New("cannot verify persisted grant credential")

// Prefer an independent, stable high-entropy grant.key so rotating the REST
// credential does not affect replay. Legacy deployments derive a separate
// key per binding from the configured credential (never a session bearer).
func (c *Connection) GrantCipher(binding string) (cipher.AEAD, error) {
	secret := c.creds.GrantKey
	if secret != "" && len(secret) < 32 {
		return nil, fmt.Errorf("%w: grant.key must contain at least 32 bytes", ErrGrantRecord)
	}
	if secret == "" {
		secret = c.creds.Token
	}
	salt := sha256.Sum256([]byte("qumulo-cosi/grant/v1\x00" + binding))
	var key []byte
	var err error
	if secret != "" {
		key, err = hkdf.Key(sha256.New, []byte(secret), salt[:], "S3 credential replay", 32)
	} else {
		key, err = pbkdf2.Key(sha256.New, c.creds.Password, salt[:], 600000, 32)
	}
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (c *Connection) grantRecordRef(ctx context.Context, file string) (string, error) {
	a, err := c.FileAttributes(ctx, file)
	if err != nil {
		if api, ok := AsAPIError(err); ok && api.IsNotFound() {
			return "", nil
		}
		return "", err
	}
	if a.Path != file || a.Type != "FS_FILE_TYPE_FILE" || a.ID == "" {
		return "", ErrGrantRecord
	}
	return fileIDRef(a.ID)
}

// ReadGrantRecord returns nil only when the record is absent. An interrupted
// write (empty or truncated file) cannot become permission to issue a new key.
func (c *Connection) ReadGrantRecord(ctx context.Context, file string, aead cipher.AEAD) (*AccessKey, error) {
	ref, err := c.grantRecordRef(ctx, file)
	if err != nil || ref == "" {
		return nil, err
	}
	var sealed []byte
	if _, err := c.doRequest(ctx, http.MethodGet, ref+"/data", nil, nil, nil, "application/octet-stream", &sealed); err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nil, sealed, []byte(file))
	if err != nil {
		return nil, ErrGrantRecord
	}
	var k AccessKey
	if json.Unmarshal(plain, &k) != nil || k.SecretAccessKey == "" || k.AccessKeyID == "" {
		return nil, ErrGrantRecord
	}
	return &k, nil
}

// CreateGrantRecord only writes by the immutable ID returned by an exclusive
// CREATE_FILE. A competing writer or ambiguous result must be resolved by
// reading the winning record, never by overwriting it or retiring its key.
func (c *Connection) CreateGrantRecord(ctx context.Context, file string, aead cipher.AEAD, k *AccessKey) error {
	plain, err := json.Marshal(k)
	if err != nil {
		return ErrGrantRecord
	}
	sealed := aead.Seal(nil, nil, plain, []byte(file))
	var attrs FileAttributes
	_, err = c.DoJSON(ctx, http.MethodPost, filePath(path.Dir(file), "/entries/"), nil, nil, map[string]string{"name": path.Base(file), "action": "CREATE_FILE"}, &attrs)
	if err != nil {
		return err
	}
	if attrs.Path != file || attrs.Type != "FS_FILE_TYPE_FILE" {
		return ErrGrantRecord
	}
	ref, err := fileIDRef(attrs.ID)
	if err != nil {
		return err
	}
	_, err = c.doRequest(ctx, http.MethodPut, ref+"/data", nil, nil, sealed, "application/octet-stream", nil)
	return err
}

// DeleteGrantRecord is only used during explicit revocation, after removing
// the keys. It does not require the original wrapping credential.
func (c *Connection) DeleteGrantRecord(ctx context.Context, file string) error {
	ref, err := c.grantRecordRef(ctx, file)
	if err != nil || ref == "" {
		return err
	}
	_, err = c.DoJSON(ctx, http.MethodDelete, ref, nil, nil, nil, nil)
	if api, ok := AsAPIError(err); ok && api.IsNotFound() {
		return nil
	}
	return err
}
