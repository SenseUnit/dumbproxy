package handler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestHandleGetRandomInvalidLength(t *testing.T) {
	for _, path := range []string{"", "/", "x", "/abc", "/-5"} {
		t.Run("path="+path, func(t *testing.T) {
			forwarded := 0
			proxy := NewProxyHandler(&Config{
				Forward: func(ctx context.Context, username string, incoming, outgoing io.ReadWriteCloser, network, address string) error {
					forwarded++
					return nil
				},
			})
			rr := httptest.NewRecorder()
			req := &http.Request{
				Method:     "GETRANDOM",
				URL:        &url.URL{Scheme: "http", Host: "proxy.example", Path: path},
				Host:       "proxy.example",
				RemoteAddr: "198.51.100.7:1234",
				ProtoMajor: 1,
			}

			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("HandleGetRandom panicked: %v", r)
					}
				}()
				proxy.HandleGetRandom(rr, req, "")
			}()

			if rr.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rr.Code, http.StatusBadRequest)
			}
			if forwarded != 0 {
				t.Errorf("forward called %d times for invalid length, want 0", forwarded)
			}
			if got := strings.Count(rr.Body.String(), "Incorrect requested random data length"); got != 1 {
				t.Errorf("error message written %d times, want 1; body = %q", got, rr.Body.String())
			}
		})
	}
}

func TestHandleGetRandomValidLength(t *testing.T) {
	forwarded := 0
	proxy := NewProxyHandler(&Config{
		Forward: func(ctx context.Context, username string, incoming, outgoing io.ReadWriteCloser, network, address string) error {
			forwarded++
			return nil
		},
	})
	rr := httptest.NewRecorder()
	req := &http.Request{
		Method:     "GETRANDOM",
		URL:        &url.URL{Scheme: "http", Host: "proxy.example", Path: "/32"},
		Host:       "proxy.example",
		RemoteAddr: "198.51.100.7:1234",
		ProtoMajor: 1,
	}

	proxy.HandleGetRandom(rr, req, "")

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rr.Code, http.StatusOK)
	}
	if got := rr.Header().Get("Content-Length"); got != "32" {
		t.Errorf("Content-Length = %q, want 32", got)
	}
	if forwarded != 1 {
		t.Errorf("forward called %d times, want 1", forwarded)
	}
}
