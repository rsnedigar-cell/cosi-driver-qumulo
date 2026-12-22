package qumulo

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type limitTestBucketList struct {
	Entries []struct {
		Name string `json:"name"`
		Pad  string `json:"pad"`
	} `json:"entries"`
}

func bigBucketList(n int) string {
	var b strings.Builder
	b.WriteString(`{"entries":[`)
	pad := strings.Repeat("x", 1024)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"bucket-%d","pad":"%s"}`, i, pad)
	}
	b.WriteString(`]}`)
	return b.String()
}

func TestLargeJSONListResponseDecodes(t *testing.T) {
	body := bigBucketList(1500) // ~1.6 MiB, above the old 1 MiB cap
	if len(body) <= 1<<20 {
		t.Fatalf("fixture too small: %d", len(body))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "token"}})
	if err != nil {
		t.Fatal(err)
	}
	var out limitTestBucketList
	if _, err := conn.DoJSON(context.Background(), http.MethodGet, "/v1/s3/buckets/", nil, nil, nil, &out); err != nil {
		t.Fatalf("large list response failed: %v", err)
	}
	if len(out.Entries) != 1500 || out.Entries[1499].Name != "bucket-1499" {
		t.Fatalf("large list decoded incompletely: %d entries", len(out.Entries))
	}
}

func TestOversizedResponseFailsExplicitly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		chunk := []byte(strings.Repeat(" ", 1<<20))
		_, _ = w.Write([]byte(`{"entries":[`))
		for written := 0; written <= maxSuccessBodyBytes; written += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		_, _ = w.Write([]byte(`]}`))
	}))
	t.Cleanup(srv.Close)
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "token"}})
	if err != nil {
		t.Fatal(err)
	}
	var out limitTestBucketList
	_, err = conn.DoJSON(context.Background(), http.MethodGet, "/v1/s3/buckets/", nil, nil, nil, &out)
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized response: got %v, want ErrResponseTooLarge", err)
	}
}

func TestTruncatedResponseFailsExplicitly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		c, _, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		// Promise more bytes than are sent, then drop the connection.
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{\"entries\":[{\"name\":\"a\"}"))
		_ = c.(*net.TCPConn).Close()
	}))
	t.Cleanup(srv.Close)
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "token"}})
	if err != nil {
		t.Fatal(err)
	}
	var out limitTestBucketList
	_, err = conn.DoJSON(context.Background(), http.MethodGet, "/v1/s3/buckets/", nil, nil, nil, &out)
	if err == nil {
		t.Fatal("truncated response decoded without error")
	}
	if !strings.Contains(err.Error(), "read response body") {
		t.Fatalf("truncated response error not explicit: %v", err)
	}
}
