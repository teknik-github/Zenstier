package pins

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

// HTTPClient returns a client for the dashboard whose TLS connections are
// checked against the server pins. Redirects are never followed: one could
// carry a bearer token to another host. timeout 0 means none (the request
// context bounds it instead).
func (s *Store) HTTPClient(timeout time.Duration) *http.Client {
	return NewHTTPClient(s.VerifyConnection(Server), timeout)
}

// NewHTTPClient builds a client with an optional extra TLS check.
func NewHTTPClient(verify func(tls.ConnectionState) error, timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:       tls.VersionTLS12,
		VerifyConnection: verify,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// IsHTTPS reports whether a server URL uses TLS, and so can be pinned.
func IsHTTPS(serverURL string) bool {
	u, err := url.Parse(serverURL)
	return err == nil && u.Scheme == "https"
}

// ProbeServer opens and closes one TLS connection to the dashboard so that a
// pending server pin set can be promoted without waiting for the next file
// transfer. A plain http:// URL is skipped.
func (s *Store) ProbeServer(ctx context.Context, serverURL string) error {
	u, err := url.Parse(serverURL)
	if err != nil || u.Scheme != "https" {
		return nil
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 15 * time.Second},
		Config: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			ServerName:       host,
			VerifyConnection: s.VerifyConnection(Server),
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("probe %s: %w", host, err)
	}
	return conn.Close()
}
