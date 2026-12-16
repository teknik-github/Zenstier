package dispatch

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

func pinsMsg(t *testing.T, update *protocol.PinUpdate) fakeMsg {
	t.Helper()
	raw, err := json.Marshal(protocol.Command{
		V: protocol.Version, ID: "pins-1", Type: protocol.TypeUpdatePins,
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
		TLSPins: update,
	})
	if err != nil {
		t.Fatal(err)
	}
	return fakeMsg{payload: raw}
}

func TestUpdatePinsStagedAndAcknowledged(t *testing.T) {
	c := &capture{}
	d := newDispatcher(c)
	var got *protocol.PinUpdate
	d.SetPinStager(func(u *protocol.PinUpdate) error { got = u; return nil })
	d.HandleMessage(nil, pinsMsg(t, &protocol.PinUpdate{ID: "set-1", Broker: []string{"x"}}))
	r := only(t, c)
	if r.Status != protocol.StatusCompleted || got == nil || got.ID != "set-1" {
		t.Fatalf("result %+v, staged %+v", r, got)
	}
}

func TestUpdatePinsFailureReported(t *testing.T) {
	c := &capture{}
	d := newDispatcher(c)
	d.SetPinStager(func(*protocol.PinUpdate) error { return errors.New("invalid pin") })
	d.HandleMessage(nil, pinsMsg(t, &protocol.PinUpdate{ID: "set-1"}))
	r := only(t, c)
	if r.Status != protocol.StatusFailed || r.ErrorCode != protocol.ErrPinsInvalid {
		t.Fatalf("result %+v", r)
	}
}

func TestUpdatePinsRequiresID(t *testing.T) {
	c := &capture{}
	d := newDispatcher(c)
	d.SetPinStager(func(*protocol.PinUpdate) error { t.Fatal("staged without id"); return nil })
	d.HandleMessage(nil, pinsMsg(t, &protocol.PinUpdate{}))
	if r := only(t, c); r.ErrorCode != protocol.ErrInvalidCommand {
		t.Fatalf("result %+v", r)
	}
}

func TestUpdatePinsUnsupportedWithoutStager(t *testing.T) {
	c := &capture{}
	d := newDispatcher(c)
	d.HandleMessage(nil, pinsMsg(t, &protocol.PinUpdate{ID: "set-1"}))
	if r := only(t, c); r.ErrorCode != protocol.ErrUnsupportedType {
		t.Fatalf("result %+v", r)
	}
}
