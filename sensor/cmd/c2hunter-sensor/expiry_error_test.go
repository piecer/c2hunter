package main

import (
	"context"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gopacket"

	"c2hunter/sensor/config"
	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/runtime"
)

// Hold A's end sample while the reader hands off a terminal failure. B is
// still unexpired at removal, so the relative order determines its wire end.
type failingPollSource struct {
	frame                 []byte
	entered, resume, fail chan struct{}
	once                  sync.Once
	closed                bool
}

func (s *failingPollSource) Open(string, int) (capture.RawSource, error) { return s, nil }
func (s *failingPollSource) Close() error                                { s.closed = true; return nil }
func (s *failingPollSource) SampleDrops() (uint64, bool) {
	s.once.Do(func() { close(s.entered); <-s.resume })
	return 0, true
}

func (s *failingPollSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if frame := s.frame; frame != nil {
		s.frame = nil
		return frame, gopacket.CaptureInfo{Timestamp: time.Now(), Length: len(frame), CaptureLength: len(frame)}, nil
	}
	<-s.fail
	return nil, gopacket.CaptureInfo{}, syscall.EIO
}

func TestEmptyPollPreservesOrderedSourceError(t *testing.T) {
	for _, order := range []string{"fault-first", "poll-first"} {
		t.Run(order, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkPollError(t, order) })
		})
	}
}

func checkPollError(t *testing.T, order string) {
	c := negotiatedConfig(t)
	c.Agent.CaptureMode = config.CaptureModeOnDemand
	c.CaptureJobs[0].StartTime = time.Now()
	c.CaptureJobs[0].EndTime = time.Now().Add(750 * time.Millisecond)
	peer := c.CaptureJobs[0]
	peer.JobID, peer.CaptureID, peer.EndTime = peerCapture, peerCapture, time.Now().Add(time.Minute)
	c.CaptureJobs = append(c.CaptureJobs, peer)
	src := &failingPollSource{frame: makeSource(t).frame, entered: make(chan struct{}), resume: make(chan struct{}), fail: make(chan struct{})}
	u := &expiryUploader{}
	members, err := buildWithOpener(c, u, src)
	if err != nil {
		t.Fatal(err)
	}
	sup := runtime.NewSupervisor()
	if err := sup.Apply(c.DesiredVersion, members); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()
	<-src.entered
	synctest.Wait()
	if order == "fault-first" {
		close(src.fail)
		synctest.Wait()
	}
	snapshot := sup.Snapshot()
	ready := snapshot.CaptureReadiness.Interfaces
	if snapshot.ReceivedPackets != 1 || len(ready) != 1 || ready[0].CaptureReady != (order == "poll-first") {
		t.Errorf("unexpected state at poll: %+v", snapshot)
	}
	next := c
	next.CaptureJobs = nil
	poll := make(chan error, 1)
	go func() { poll <- applyPoll(sup, c, next, u, false) }()
	synctest.Wait()
	if order == "poll-first" {
		close(src.fail)
		synctest.Wait()
	}
	close(src.resume)
	err = <-poll
	cancel()
	if joined := <-done; joined != nil || err != nil || !src.closed {
		t.Fatalf("poll=%v join=%v closed=%t", err, joined, src.closed)
	}
	checkOrderedEnds(t, u, order)
}

func checkOrderedEnds(t *testing.T, u *expiryUploader, order string) {
	t.Helper()
	want := "ERROR"
	if order == "poll-first" {
		want = "CANCELLED"
	}
	reasons := make(map[string]string)
	for _, end := range u.ends {
		if end.Validate() != nil || end.FinalSequence != 1 {
			t.Fatalf("invalid declaration: %+v", end)
		}
		reasons[end.CaptureID] = end.StopReason
	}
	if len(u.ends) != 2 || u.packets != 2 || reasons[analysisID] != "ERROR" || reasons[peerCapture] != want {
		t.Fatalf("A=%s B=%s (want %s), packets=%d", reasons[analysisID], reasons[peerCapture], want, u.packets)
	}
}
