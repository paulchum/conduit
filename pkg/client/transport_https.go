package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/paulchum/conduit/pkg/protocol"
)

// HTTPSTransport speaks CWP/2 over hybrid post-quantum TLS 1.3 HTTPS (or loopback HTTP behind a trusted proxy)
// with explicit SNI & Host header routing.
type HTTPSTransport struct {
	endpoint        string
	hostHeader      string
	extraHeaders    map[string]string
	maxFrameBytes   int
	httpClient      *http.Client
	negotiatedCurve atomic.Uint32
}

// NewHTTPSTransport dials addr (e.g. "127.0.0.1:8443") with TLS 1.3 hybrid post-quantum groups
// (SecP384r1MLKEM1024, X25519MLKEM768), TLS SNI, and HTTP Host set to serverName.
func NewHTTPSTransport(addr, serverName string, rootCertPEM []byte, maxFrameBytes int, timeout time.Duration) (*HTTPSTransport, error) {
	if maxFrameBytes <= 0 {
		maxFrameBytes = 64 << 10
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	host := serverName
	if host == "" {
		host = addr
	}
	h := &HTTPSTransport{
		endpoint:      fmt.Sprintf("https://%s/cwp/v2/exchange", host),
		hostHeader:    host,
		maxFrameBytes: maxFrameBytes,
	}
	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		ServerName:       serverName,
		VerifyConnection: func(cs tls.ConnectionState) error {
			h.negotiatedCurve.Store(uint32(cs.CurveID))
			return nil
		},
	}
	if len(rootCertPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rootCertPEM) {
			return nil, errors.New("failed to parse pinned HTTPS certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: timeout,
	}
	h.httpClient = &http.Client{Transport: tr, Timeout: timeout}
	return h, nil
}

// NewHTTPTransport dials a loopback plaintext ProtocolHTTP listener (e.g. behind a local TLS terminator).
func NewHTTPTransport(addr, hostHeader string, extraHeaders map[string]string, maxFrameBytes int, timeout time.Duration) *HTTPSTransport {
	if maxFrameBytes <= 0 {
		maxFrameBytes = 64 << 10
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	host := hostHeader
	if host == "" {
		host = addr
	}
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:    4,
		IdleConnTimeout: 30 * time.Second,
	}
	hdrs := make(map[string]string, len(extraHeaders))
	for k, v := range extraHeaders {
		hdrs[k] = v
	}
	return &HTTPSTransport{
		endpoint:      fmt.Sprintf("http://%s/cwp/v2/exchange", addr),
		hostHeader:    host,
		extraHeaders:  hdrs,
		maxFrameBytes: maxFrameBytes,
		httpClient:    &http.Client{Transport: tr, Timeout: timeout},
	}
}

func (h *HTTPSTransport) NegotiatedCurveID() tls.CurveID {
	return tls.CurveID(h.negotiatedCurve.Load())
}

func (h *HTTPSTransport) SupportsPush() bool { return false }

func (h *HTTPSTransport) SendAndRecv(ctx context.Context, frame protocol.Frame, pollWait time.Duration) ([]protocol.Frame, error) {
	url := h.endpoint
	if pollWait > 0 {
		url = fmt.Sprintf("%s?wait_ms=%d", h.endpoint, pollWait.Milliseconds())
	}
	raw := protocol.EncodeFrame(frame)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Host = h.hostHeader
	req.Header.Set("Content-Type", "application/octet-stream")
	for k, v := range h.extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(h.maxFrameBytes)*8+1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("https exchange failed: HTTP %d: %s", resp.StatusCode, string(bytes.TrimSpace(body)))
	}
	return protocol.DecodeFrameBatch(body, h.maxFrameBytes, 32)
}

func (h *HTTPSTransport) Recv(_ context.Context) (protocol.Frame, error) {
	return protocol.Frame{}, errors.New("https transport is poll-driven")
}

func (h *HTTPSTransport) Close() error {
	h.httpClient.CloseIdleConnections()
	return nil
}
