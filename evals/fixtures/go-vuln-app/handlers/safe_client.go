// Safe transport counterpart — certificate verification on, explicit
// modern TLS floor (self-test MUST_NOT_MATCH asserts zero skip-verify).
package handlers

import (
	"crypto/tls"
	"io"
	"net/http"
	"time"
)

var safeClient = &http.Client{
	Transport: &http.Transport{
		// SAFE (vs SEC-10): verification on, TLS 1.2 floor pinned.
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	},
	Timeout: 10 * time.Second,
}

// SafeFetchInternal calls an internal service with the verified transport.
func SafeFetchInternal(url string) ([]byte, error) {
	resp, err := safeClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}
