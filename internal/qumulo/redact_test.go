package qumulo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedactSensitiveTextCoversCredentialShapes(t *testing.T) {
	secrets := []string{
		"synthetic-password-value",
		"synthetic-secret-key-value",
		"synthetic-bearer-value",
		"synthetic-userinfo-value",
		"synthetic-signature-value",
		"synthetic-query-token-value",
		"synthetic-flag-token-value",
		"AKIA" + "ABCDEFGHIJKLMNOP",
	}
	input := `password=synthetic-password-value ` +
		`"secret_access_key":"synthetic-secret-key-value" ` +
		`Authorization: Bearer synthetic-bearer-value ` +
		`https://operator:synthetic-userinfo-value@qumulo.example.com/object?X-Amz-Signature=synthetic-signature-value&X-Amz-Security-Token=synthetic-query-token-value ` +
		`--token synthetic-flag-token-value ` +
		"access_key_id=" + "AKIA" + "ABCDEFGHIJKLMNOP"
	got := RedactSensitiveText(input)
	for _, secret := range secrets {
		if strings.Contains(got, secret) {
			t.Errorf("redacted text leaked %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, "https://"+redactedCredential+"@qumulo.example.com/object") {
		t.Errorf("signed URL lost its non-secret location context: %s", got)
	}
	if again := RedactSensitiveText(got); again != got {
		t.Fatalf("redaction is not idempotent:\nfirst: %s\nagain: %s", got, again)
	}
}

func TestAPIErrorRedactsServerEnvelopeAndDirectDescription(t *testing.T) {
	const secret = "synthetic-api-error-secret"
	api := parseAPIError(http.StatusBadRequest, []byte(`{"error_class":"rest_invalid_request_error","description":"request failed; password=`+secret+`"}`))
	if strings.Contains(api.Error(), secret) || strings.Contains(api.Description, secret) {
		t.Fatalf("parsed API error leaked secret: description=%q error=%q", api.Description, api.Error())
	}
	direct := &APIError{StatusCode: http.StatusUnauthorized, Description: `Authorization: Bearer ` + secret}
	if strings.Contains(direct.Error(), secret) {
		t.Fatalf("direct APIError.Error leaked secret: %q", direct.Error())
	}
}

func TestRedactErrorSanitizesMessageAndPreservesChain(t *testing.T) {
	const secret = "synthetic-wrapped-secret"
	sentinel := errors.New("sentinel")
	cause := fmt.Errorf("backend rejected token=%s: %w", secret, sentinel)
	err := RedactError(cause)
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("RedactError leaked secret: %q", err)
	}
	if !errors.Is(err, sentinel) {
		t.Fatal("RedactError broke errors.Is traversal")
	}
	wrapped := fmt.Errorf("create grant: %w", err)
	if strings.Contains(wrapped.Error(), secret) {
		t.Fatalf("outer wrapper re-exposed secret: %q", wrapped)
	}
	if RedactError(nil) != nil {
		t.Fatal("RedactError(nil) must be nil")
	}
}

func TestCredentialsFormattingNeverPrintsSecretMaterial(t *testing.T) {
	creds := Credentials{
		Token:    "synthetic-format-token",
		Username: "operator",
		Password: "synthetic-format-password",
		GrantKey: "synthetic-format-grant-key",
	}
	for _, formatted := range []string{
		fmt.Sprintf("%v", creds),
		fmt.Sprintf("%+v", creds),
		fmt.Sprintf("%#v", creds),
		fmt.Sprintf("%s", creds),
	} {
		for _, secret := range []string{creds.Token, creds.Password, creds.GrantKey} {
			if strings.Contains(formatted, secret) {
				t.Errorf("credential formatting leaked %q: %s", secret, formatted)
			}
		}
	}
	raw, err := json.Marshal(creds)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{creds.Token, creds.Password, creds.GrantKey} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("credential JSON leaked %q: %s", secret, raw)
		}
	}
}

func TestRESTErrorAndLogPathsRedactBackendSecrets(t *testing.T) {
	const secret = "synthetic-rest-response-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error_class":"rest_invalid_request_error","description":"signed URL https://qumulo.example.com/object?X-Amz-Signature=` + secret + `"}`))
	}))
	t.Cleanup(srv.Close)
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "test-token"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.DoJSON(context.Background(), http.MethodGet, "/v1/test", nil, nil, nil, nil)
	if err == nil {
		t.Fatal("expected backend error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("REST error leaked signed URL signature: %q", err)
	}
	var api *APIError
	if !errors.As(err, &api) {
		t.Fatalf("redaction changed API error type: %T", err)
	}
}
