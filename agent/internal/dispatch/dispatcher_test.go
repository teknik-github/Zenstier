package dispatch

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/protocol"
)

type recordingPublisher struct{ ids []string }

func (p *recordingPublisher) PublishResult(r *protocol.Result) error {
	p.ids = append(p.ids, r.ID)
	return nil
}

type recordingSpooler struct {
	ids []string
	err error
}

func (s *recordingSpooler) Submit(id string, _ []byte) error {
	if s.err != nil {
		return s.err
	}
	s.ids = append(s.ids, id)
	return nil
}

func newTestDispatcher() (*Dispatcher, *recordingPublisher, *recordingSpooler) {
	pub := &recordingPublisher{}
	sp := &recordingSpooler{}
	cfg := config.Defaults().Exec
	d := New("dev-1", cfg, pub, slog.New(slog.NewTextHandler(io.Discard, nil)))
	withAuth(d)
	d.SetSpooler(sp)
	return d, pub, sp
}

func final(id string) *protocol.Result {
	return &protocol.Result{
		V: protocol.Version, ID: id, Kind: protocol.KindResult, Status: protocol.StatusCompleted,
	}
}

func TestTerminalResultsAreSpooledByType(t *testing.T) {
	d, pub, sp := newTestDispatcher()

	d.finish(protocol.TypeExec, final("exec-1"))
	d.finish(protocol.TypeFilePut, final("put-1"))
	d.reject(protocol.TypeExec, "rej-1", protocol.ErrExpired, "expired")
	d.finish(protocol.TypeCollectFacts, final("facts-1"))
	d.finish(protocol.TypePtyOpen, final("pty-1"))
	d.finish(protocol.TypeUpdateGroups, final("groups-1"))

	if got, want := len(sp.ids), 3; got != want {
		t.Fatalf("spooled %v, want exec-1, put-1, rej-1", sp.ids)
	}
	if got, want := len(pub.ids), 3; got != want {
		t.Fatalf("published directly %v, want facts-1, pty-1, groups-1", pub.ids)
	}
}

func TestSpoolFailureFallsBackToDirectPublish(t *testing.T) {
	d, pub, sp := newTestDispatcher()
	sp.err = errors.New("read-only file system")

	d.finish(protocol.TypeExec, final("exec-1"))
	if len(pub.ids) != 1 || pub.ids[0] != "exec-1" {
		t.Fatalf("published %v, want exec-1", pub.ids)
	}
}
