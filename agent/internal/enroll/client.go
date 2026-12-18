// Package enroll exchanges a one-time enrollment token for MQTT credentials.
package enroll

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/osinfo"
	"github.com/zenstier/agent/internal/protocol"
)

type request struct {
	Hostname     string           `json:"hostname,omitempty"`
	OS           *protocol.OSInfo `json:"os,omitempty"`
	AgentVersion string           `json:"agent_version,omitempty"`
}

type MQTTCreds struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type Response struct {
	DeviceID string    `json:"device_id"`
	MQTT     MQTTCreds `json:"mqtt"`
	CAPem    string    `json:"ca_pem"`
	Groups   []string  `json:"groups"`
	// TLSPins is the server's pin set, when it has one configured.
	TLSPins *protocol.PinUpdate `json:"tls_pins,omitempty"`
	// CommandKey is the certificate of the key the dashboard signs commands
	// with, when it has one configured.
	CommandKey *protocol.CommandKeyCert `json:"command_key,omitempty"`

	// TLS is the enrollment connection's state; nil over plain http.
	TLS *tls.ConnectionState `json:"-"`
}

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// Enroll posts the host facts and the token to the dashboard API. client
// may enforce server pins given on the command line; nil uses a plain one.
func Enroll(serverURL, token string, client *http.Client) (*Response, error) {
	facts := osinfo.Cached()
	body, err := json.Marshal(request{
		Hostname:     facts.Hostname,
		OS:           facts,
		AgentVersion: buildinfo.Version,
	})
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(serverURL, "/") + "/api/v1/agent/enroll"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "zenstier-agent/"+buildinfo.Version)

	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	// A redirect could move the token (and the answer) to another origin or
	// down to plain http: follow none.
	redirects := *client
	redirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &redirects
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contact server: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		var apiErr apiError
		if json.Unmarshal(raw, &apiErr) == nil && apiErr.Message != "" {
			return nil, fmt.Errorf("%s (%s)", apiErr.Message, apiErr.Error)
		}
		return nil, fmt.Errorf("server returned %s", resp.Status)
	}

	var out Response
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if out.DeviceID == "" || out.MQTT.Password == "" {
		return nil, fmt.Errorf("server returned an incomplete enrollment")
	}
	out.TLS = resp.TLS
	return &out, nil
}
