package cmdsig

import (
	"encoding/json"
	"errors"
	"time"
)

// Frame kinds: the session topics a frame arrives on.
const (
	FramePty  = "pty"
	FrameLogs = "logs"
)

// FrameTarget is what a frame for one session must be signed for.
func FrameTarget(kind, deviceID, sessionID string) string {
	return kind + "/" + deviceID + "/" + sessionID
}

// FrameOpener verifies input frames on the terminal and log-follow session
// topics. A per-session secret inside pty_open would not do: the server's
// broker identity can read the command topic, so only the signing key can
// vouch for a keystroke.
type FrameOpener struct {
	Keys     *Keyring
	Guard    *FrameGuard
	DeviceID string
}

// Open returns the frame payload once its signature, target and sequence
// number check out.
func (o *FrameOpener) Open(kind, sessionID string, raw []byte, now time.Time) ([]byte, error) {
	if o == nil || o.Keys == nil || o.Guard == nil {
		return nil, ErrNoKey
	}
	target := FrameTarget(kind, o.DeviceID, sessionID)
	payload, err := o.Keys.OpenFrame(raw, target, now)
	if err != nil {
		return nil, err
	}
	var f struct {
		Seq int64 `json:"seq"`
	}
	if err := json.Unmarshal(payload, &f); err != nil {
		return nil, errors.New("malformed input frame")
	}
	if err := o.Guard.Accept(target, f.Seq, now); err != nil {
		return nil, err
	}
	return payload, nil
}
