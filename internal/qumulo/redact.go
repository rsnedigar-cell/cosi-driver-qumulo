package qumulo

import (
	"errors"
	"regexp"
)

const redactedCredential = "[REDACTED]"

// Sensitive values arrive in several shapes: JSON error envelopes, command
// line-style flags, HTTP headers, URL userinfo/query parameters, and free-form
// transport errors. Keep the patterns here so every outward error/log path
// applies the same policy instead of relying on each caller to remember which
// credential fields a backend might echo.
const sensitiveKey = `(?:password|passwd|passphrase|token|secret(?:[._-]?(?:access[._-]?)?key)?|access[._-]?key(?:[._-]?id)?|grant[._-]?key|authorization|proxy[._-]?authorization|api[._-]?key|private[._-]?key|credentials?|signature|x[._-]?amz[._-]?(?:signature|security[._-]?token|credential))`

// sensitiveValue consumes exactly one credential, including an optional HTTP
// authentication scheme. It deliberately stops at whitespace and URL/query or
// JSON delimiters so redacting an Authorization header cannot swallow a signed
// URL (or any later text) that follows it in the same backend error.
const sensitiveValue = `(?i:(?:bearer|basic)[\t ]+[^\s,;&}\]]+)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&}\]]+`

var (
	privateKeyBlockPattern = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)
	urlUserInfoPattern     = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@`)
	authorizationPattern   = regexp.MustCompile(`(?i)(["']?(?:proxy[._-]?)?authorization["']?\s*[:=]\s*)(` + sensitiveValue + `)`)
	sensitiveAssignPattern = regexp.MustCompile(`(?i)(["']?\b(?:[a-z0-9]+[._-])*` + sensitiveKey + `["']?\s*[:=]\s*)(` + sensitiveValue + `)`)
	sensitiveFlagPattern   = regexp.MustCompile(`(?i)(--?(?:[a-z0-9]+[._-])*` + sensitiveKey + `\s+)(` + sensitiveValue + `)`)
	bearerPattern          = regexp.MustCompile(`(?i)\bBearer[\t ]+[A-Za-z0-9._~+/=:%-]+`)
	jwtPattern             = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	accessKeyIDPattern     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
)

// RedactSensitiveText removes credential material from text intended for an
// error or log. Signed URLs remain recognizable by scheme/host/path, but their
// userinfo and credential/signature query values are replaced. It is safe to
// apply more than once.
func RedactSensitiveText(text string) string {
	if text == "" {
		return ""
	}
	text = privateKeyBlockPattern.ReplaceAllString(text, redactedCredential)
	text = urlUserInfoPattern.ReplaceAllString(text, `${1}`+redactedCredential+`@`)
	text = authorizationPattern.ReplaceAllString(text, `${1}"`+redactedCredential+`"`)
	text = sensitiveAssignPattern.ReplaceAllString(text, `${1}"`+redactedCredential+`"`)
	text = sensitiveFlagPattern.ReplaceAllString(text, `${1}"`+redactedCredential+`"`)
	text = bearerPattern.ReplaceAllString(text, "Bearer "+redactedCredential)
	text = jwtPattern.ReplaceAllString(text, redactedCredential)
	text = accessKeyIDPattern.ReplaceAllString(text, redactedCredential)
	return text
}

type redactedError struct {
	cause error
}

func (e *redactedError) Error() string {
	if e == nil || e.cause == nil {
		return ""
	}
	return RedactSensitiveText(e.cause.Error())
}

func (e *redactedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// RedactError wraps err so its message is sanitized on every formatting call
// while errors.Is/errors.As still traverse to the original error. Nil is
// returned unchanged, and an already redacted wrapper is not wrapped again.
func RedactError(err error) error {
	if err == nil {
		return nil
	}
	var already *redactedError
	if errors.As(err, &already) && already == err {
		return err
	}
	return &redactedError{cause: err}
}
