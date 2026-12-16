// Package creds chooses which broker password the agent connects with, so a
// credential rotation can never lock the device out.
//
// A rotation is driven by the server in this order:
//
//  1. rotate_credential delivers a new password over the device's own,
//     ACL-protected command topic.
//  2. Stage persists it as pending, next to the current password, and only
//     then does the agent acknowledge.
//  3. On the acknowledgement the server sets the new password at the broker,
//     which ends the live session.
//  4. The agent reconnects. Every candidate (current, then each pending one)
//     is tried in turn on an authentication failure; the first that works
//     becomes current and older ones are dropped.
//
// If the server never gets to step 3, the current password keeps working and
// the pending one costs at most one refused attempt per reconnect.
package creds

import (
	"errors"
	"fmt"
	"sync"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/eclipse/paho.mqtt.golang/packets"

	"github.com/zenstier/agent/internal/config"
)

// MaxPending bounds the staged passwords kept. The server only switches to
// the password the agent acknowledged last, but keeping a few older ones
// covers a switch the server reported as failed that the broker applied
// anyway.
const MaxPending = 3

// MinPasswordLen refuses a password too short to be one the server generated.
const MinPasswordLen = 32

// Store owns the MQTT credential fields of a Config. Every change to the
// config file goes through it, so a credential save and a groups save cannot
// interleave.
type Store struct {
	mu   sync.Mutex
	cfg  *config.Config
	save func(*config.Config) error
	// cursor indexes candidates(): 0 is the current password, i > 0 is
	// PendingPasswords[i-1]. It picks the password for the next attempt.
	cursor int
	// given is the password handed to the latest attempt. Outcomes are
	// matched by value, not index, because staging shifts the indexes.
	given string
}

// New wraps cfg. save persists the whole config; nil keeps changes in memory
// (tests, or a config with no file).
func New(cfg *config.Config, save func(*config.Config) error) *Store {
	return &Store{cfg: cfg, save: save}
}

func (s *Store) persist() error {
	if s.save == nil {
		return nil
	}
	return s.save(s.cfg)
}

func (s *Store) candidates() int { return 1 + len(s.cfg.MQTT.PendingPasswords) }

func (s *Store) passwordAt(i int) string {
	if i == 0 {
		return s.cfg.MQTT.Password
	}
	return s.cfg.MQTT.PendingPasswords[i-1].Password
}

// indexOf is the candidate index holding password, or -1.
func (s *Store) indexOf(password string) int {
	for i := 0; i < s.candidates(); i++ {
		if s.passwordAt(i) == password {
			return i
		}
	}
	return -1
}

// Credentials is a paho CredentialsProvider: it is called for every
// connection attempt, first connect and reconnects alike.
func (s *Store) Credentials() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cursor >= s.candidates() {
		s.cursor = 0
	}
	s.given = s.passwordAt(s.cursor)
	return s.cfg.MQTT.Username, s.given
}

// AttemptFailed moves to the next candidate when the broker refused the
// password. Network failures keep the cursor: they say nothing about which
// password is right.
func (s *Store) AttemptFailed(err error) {
	if !IsAuthFailure(err) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.indexOf(s.given); i >= 0 {
		s.cursor = (i + 1) % s.candidates()
	}
}

// IsAuthFailure reports whether a connect error is the broker refusing the
// credentials. Mosquitto answers a wrong password with "not authorised".
func IsAuthFailure(err error) bool {
	return errors.Is(err, packets.ErrorRefusedBadUsernameOrPassword) ||
		errors.Is(err, packets.ErrorRefusedNotAuthorised)
}

// OnConnectionNotification feeds connection outcomes to the store. Set it
// with ClientOptions.SetConnectionNotificationHandler.
func (s *Store) OnConnectionNotification(_ mqtt.Client, n mqtt.ConnectionNotification) {
	if failed, ok := n.(mqtt.ConnectionNotificationFailed); ok {
		s.AttemptFailed(failed.Reason)
	}
}

// Connected records that the current candidate worked. A pending password
// that worked is promoted: the broker accepts exactly one password, so the
// old one and anything staged before the winner can never work again.
// Passwords staged after it are kept, since the server may still switch to
// one of them. Returns the promoted rotation id, or "".
func (s *Store) Connected() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.indexOf(s.given)
	if i <= 0 {
		// The current password worked (or nothing was handed out).
		s.cursor = 0
		return "", nil
	}
	winner := s.cfg.MQTT.PendingPasswords[i-1]
	newer := append([]config.PendingCredential(nil), s.cfg.MQTT.PendingPasswords[:i-1]...)

	s.cfg.MQTT.Password = winner.Password
	s.cfg.MQTT.CredentialID = winner.ID
	s.cfg.MQTT.PendingPasswords = newer
	s.cursor = 0
	// Kept in memory even if the write fails: the file still lists the
	// winner as pending, so a restart finds it again by falling back.
	if err := s.persist(); err != nil {
		return winner.ID, fmt.Errorf("persist promoted credential: %w", err)
	}
	return winner.ID, nil
}

// Stage persists a new password as pending. It returns only once the config
// file holds it, so the acknowledgement that lets the server switch is never
// sent for a password a crash could lose. Staging the same id again is a
// no-op, so a redelivered command is acknowledged again harmlessly.
func (s *Store) Stage(id, password string) error {
	if id == "" {
		return errors.New("credential id is empty")
	}
	if len(password) < MinPasswordLen {
		return fmt.Errorf("password shorter than %d characters", MinPasswordLen)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if id == s.cfg.MQTT.CredentialID {
		return nil
	}
	for i, p := range s.cfg.MQTT.PendingPasswords {
		if p.ID != id {
			continue
		}
		if p.Password != password {
			return fmt.Errorf("credential %s already staged with a different password", id)
		}
		// Try it first on the next reconnect, as after a fresh stage.
		s.cursor = i + 1
		return nil
	}

	prevPending := s.cfg.MQTT.PendingPasswords
	prevCursor := s.cursor
	next := append([]config.PendingCredential{{ID: id, Password: password}}, prevPending...)
	if len(next) > MaxPending {
		next = next[:MaxPending]
	}
	s.cfg.MQTT.PendingPasswords = next
	// The server switches right after the ack and that drops the session,
	// so the new password is the one to try first. If the switch never
	// happens, one refused attempt falls back to the current password.
	s.cursor = 1
	if err := s.persist(); err != nil {
		s.cfg.MQTT.PendingPasswords = prevPending
		s.cursor = prevCursor
		return fmt.Errorf("persist staged credential: %w", err)
	}
	return nil
}

// ActiveID is the rotation id of the current password, "" for the enrollment
// password. The agent reports it on connect, which is how the server learns a
// rotation finished.
func (s *Store) ActiveID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.MQTT.CredentialID
}

// Update applies fn to the config and persists it, under the same lock as
// credential changes.
func (s *Store) Update(fn func(*config.Config)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.cfg)
	return s.persist()
}
