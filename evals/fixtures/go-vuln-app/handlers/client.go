// Fixture: internal HTTP client — TLS verification disabled ground truth.
package handlers

import (
	"crypto/tls"
	"io"
	"net/http"
	"time"
)

// insecureClient is used for calls to internal services.
var insecureClient = &http.Client{
	Transport: &http.Transport{
		// SEC-10: certificate verification disabled outright — MITM on
		// any hop is undetectable; MinVersion is also unset, so the TLS
		// floor is whatever the toolchain default is, not an explicit
		// TLS 1.2+ pin.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	},
	Timeout: 10 * time.Second,
}

// FetchInternal calls an internal service through the weak transport.
func FetchInternal(url string) ([]byte, error) {
	resp, err := insecureClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}
