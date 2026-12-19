// Optional online build. Omit this file for the offline verifier.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
)

func init() { online = post }

func post(operation string, body []byte) ([]byte, error) {
	switch operation {
	case "pair", "lookup", "deposit", "claim":
	default:
		return nil, errors.New("unknown operation")
	}
	if len(body) == 0 || len(body) > 1024 {
		return nil, errors.New("invalid request size")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const origin = "https://shyfield.com"
	req, err := http.NewRequestWithContext(ctx, "POST", origin+"/api/relay", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("could not create request")
	}
	req.GetBody = nil
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Shyfield-Run", "1")
	req.Header.Set("X-Shyfield-Scenario", "encrypted-email")
	req.Header.Set("X-Shyfield-Operation", operation)

	// One direct round trip on a fresh connection. No proxy, redirects,
	// cookie jar, automatic decompression or replay of a one-use request.
	transport := &http.Transport{
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil, errors.New("relay request failed")
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
	case 403:
		return nil, errors.New("relay denied this request")
	case 409:
		return nil, errors.New("pairing already used")
	case 410:
		return nil, errors.New("pairing missing or expired")
	case 429:
		return nil, errors.New("relay rate limit reached")
	default:
		return nil, errors.New("unexpected relay status")
	}
	kind, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" || res.Header.Get("Content-Encoding") != "" {
		return nil, errors.New("invalid relay response type")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1537))
	if err != nil || len(data) == 0 || len(data) > 1536 {
		return nil, errors.New("invalid relay response")
	}
	return data, nil
}
