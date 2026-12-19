package main

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/gopacket"

	"c2hunter/sensor/config"
	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/runtime"
)

type expirySource struct {
	frame  []byte
	start  time.Time
	read   atomic.Int32
	closed bool
}

func (s *expirySource) Open(string, int) (capture.RawSource, error) { return s, nil }
func (s *expirySource) Close() error                                { s.closed = true; return nil }
func (*expirySource) DroppedPackets() uint64                        { return 0 }
func (s *expirySource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	// A non-IP frame precedes the eligible datagram in a delayed burst.
	arrival := [...]time.Duration{550, 1010, 1010}
	stamp := [...]time.Duration{540, 980, 990}
	i := int(s.read.Load())
	if i == len(arrival) || time.Until(s.start.Add(arrival[i]*time.Millisecond)) > 500*time.Millisecond {
		time.Sleep(500 * time.Millisecond)
		return nil, gopacket.CaptureInfo{}, capture.ErrPollTimeout
	}
	time.Sleep(time.Until(s.start.Add(arrival[i] * time.Millisecond)))
	s.read.Add(1)
	frame := append([]byte(nil), s.frame...)
	if i == 1 {
		frame[13] = 6
	}
	return frame, gopacket.CaptureInfo{Timestamp: s.start.Add(stamp[i] * time.Millisecond), Length: len(frame), CaptureLength: len(frame)}, nil
}

func TestDeliveryHonorsLocalDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := negotiatedConfig(t)
		c.Capture.Duration = time.Second
		src := &timedDatagrams{frame: makeSource(t).frame, start: time.Now()}
		c.CaptureJobs[0].StartTime = src.start
		c.CaptureJobs[0].EndTime = src.start.Add(2500 * time.Millisecond)
		u := &expiryUploader{}
		members, err := buildWithOpener(c, u, src)
		if err != nil {
			t.Fatal(err)
		}
		group, err := runtime.NewCaptureGroup(members)
		if err != nil {
			t.Fatal(err)
		}
		if err := group.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if u.packets != 2 || len(u.ends) != 1 || u.ends[0].StopReason == "END_TIME" || u.ends[0].Validate() != nil {
			t.Fatalf("expected two packets before the local cutoff and a partial end: %d %+v", u.packets, u.ends)
		}
	})
}

type timedDatagrams struct {
	frame []byte
	start time.Time
	index int
}

func (s *timedDatagrams) Open(string, int) (capture.RawSource, error) { return s, nil }
func (*timedDatagrams) Close() error                                  { return nil }
func (*timedDatagrams) DroppedPackets() uint64                        { return 0 }
func (s *timedDatagrams) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	// The duration starts with the first in-window observation at 100ms.
	stamps := [...]time.Duration{100, 1050, 1100, 1300}
	if s.index == len(stamps) || time.Until(s.start.Add(stamps[s.index]*time.Millisecond)) > 500*time.Millisecond {
		time.Sleep(500 * time.Millisecond)
		return nil, gopacket.CaptureInfo{}, capture.ErrPollTimeout
	}
	at := s.start.Add(stamps[s.index] * time.Millisecond)
	s.index++
	time.Sleep(time.Until(at))
	return s.frame, gopacket.CaptureInfo{Timestamp: at, Length: len(s.frame), CaptureLength: len(s.frame)}, nil
}

type expiryUploader struct {
	mu      sync.Mutex
	ends    []flowbatch.StreamEnd
	packets uint64
}

func (*expiryUploader) OpenFlowStream(context.Context, string, flowbatch.StreamOpen) error {
	return nil
}
func (u *expiryUploader) EndFlowStream(_ context.Context, _ string, end flowbatch.StreamEnd) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ends = append(u.ends, end)
	return nil
}

func (u *expiryUploader) UploadFlowBatch(_ context.Context, b flowbatch.Batch) (flowbatch.ACK, error) {
	for _, f := range b.Flows {
		u.packets += f.PacketCount
	}
	return flowbatch.ACK{BatchID: b.BatchID, Accepted: true}, nil
}

func TestLastDeliveryPollDrainsExpiryButCancelsUnexpired(t *testing.T) {
	for _, mode := range []string{"natural", "empty", "unexpired", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkLastDeliveryPoll(t, mode) })
		})
	}
}

type pendingOpenUploader struct {
	expiryUploader
	opened chan struct{}
	ack    chan struct{}
}

func (u *pendingOpenUploader) OpenFlowStream(ctx context.Context, _ string, _ flowbatch.StreamOpen) error {
	u.opened <- struct{}{}
	select {
	case <-u.ack:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Both datagrams are timestamped before the poll but neither has been handed
// off yet. Only the already expired job may drain them after registration.
func TestEmptyPollDuringRegistrationKeepsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := negotiatedConfig(t)
		c.Agent.CaptureMode = config.CaptureModeOnDemand
		src := &expirySource{frame: makeSource(t).frame, start: time.Now()}
		c.CaptureJobs[0].StartTime = src.start
		c.CaptureJobs[0].EndTime = src.start.Add(time.Second)
		peer := c.CaptureJobs[0]
		peer.JobID, peer.CaptureID, peer.EndTime = peerCapture, peerCapture, src.start.Add(2*time.Second)
		c.CaptureJobs = append(c.CaptureJobs, peer)
		u := &pendingOpenUploader{opened: make(chan struct{}, 2), ack: make(chan struct{})}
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
		<-u.opened
		<-u.opened
		time.Sleep(1250 * time.Millisecond)
		next := c
		next.CaptureJobs = nil
		poll := make(chan error, 1)
		go func() { poll <- applyPoll(sup, c, next, u, false) }()
		synctest.Wait()
		time.Sleep(time.Second)
		if src.read.Load() != 0 || len(poll) != 0 {
			t.Fatal("expected registration to hold both the reader and poll")
		}
		close(u.ack)
		err = <-poll
		cancel()
		if joined := <-done; joined != nil || err != nil || !src.closed {
			t.Fatalf("poll=%v join=%v closed=%t", err, joined, src.closed)
		}
		checkDelayedDeliveryEnd(t, u)
	})
}

func checkDelayedDeliveryEnd(t *testing.T, u *pendingOpenUploader) {
	t.Helper()
	ends := make(map[string]flowbatch.StreamEnd)
	for _, end := range u.ends {
		if err := end.Validate(); err != nil {
			t.Fatal(err)
		}
		ends[end.CaptureID] = end
	}
	a, b := ends[analysisID], ends[peerCapture]
	if len(u.ends) != 2 || a.StopReason != "END_TIME" || a.FinalSequence != 1 || b.StopReason != "CANCELLED" || b.FinalSequence != 0 || u.packets != 2 {
		t.Fatalf("delayed open: A=%s/%d B=%s/%d packets=%d", a.StopReason, a.FinalSequence, b.StopReason, b.FinalSequence, u.packets)
	}
}

func checkLastDeliveryPoll(t *testing.T, mode string) {
	c := negotiatedConfig(t)
	c.Agent.CaptureMode = config.CaptureModeOnDemand
	src := &expirySource{frame: makeSource(t).frame, start: time.Now()}
	c.CaptureJobs[0].StartTime = src.start
	c.CaptureJobs[0].EndTime = src.start.Add(995 * time.Millisecond)
	if mode == "unexpired" {
		c.CaptureJobs[0].EndTime = src.start.Add(time.Minute)
	}
	if mode == "mixed" {
		peer := c.CaptureJobs[0]
		peer.JobID, peer.CaptureID, peer.EndTime = peerCapture, peerCapture, src.start.Add(time.Minute)
		c.CaptureJobs = append(c.CaptureJobs, peer)
	}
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
	time.Sleep(time.Second)
	synctest.Wait()
	u.mu.Lock()
	ended := len(u.ends) != 0
	u.mu.Unlock()
	if src.read.Load() != 1 || ended {
		t.Fatal("expected pending read")
	}
	if mode != "natural" {
		next := c
		next.CaptureJobs = nil
		if err := applyPoll(sup, c, next, u, false); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(2 * time.Second)
	cancel()
	if err := <-done; err != nil || !src.closed || len(u.ends) != len(c.CaptureJobs) {
		t.Fatalf("unjoined reader or missing end: %v %+v", err, u.ends)
	}
	checkDeliveryEnd(t, mode, src, u)
}

func checkDeliveryEnd(t *testing.T, mode string, src *expirySource, u *expiryUploader) {
	t.Helper()
	if mode == "mixed" {
		reasons := map[string]string{}
		for _, end := range u.ends {
			reasons[end.CaptureID] = end.StopReason
		}
		// The first datagram belongs to both jobs; the delayed one only to A.
		if reasons[analysisID] != "END_TIME" || reasons[peerCapture] != "CANCELLED" || u.packets != 3 {
			t.Fatalf("mixed removal delivered %d, reasons=%v", u.packets, reasons)
		}
		return
	}
	if mode == "unexpired" {
		if u.packets != 1 || u.ends[0].StopReason != "CANCELLED" {
			t.Fatalf("explicit cancellation drained late packets: %d %+v", u.packets, u.ends)
		}
	} else if src.read.Load() != 3 || u.packets != 2 || u.ends[0].StopReason != "END_TIME" {
		t.Fatalf("expiry interrupted: raw=%d delivered=%d end=%+v", src.read.Load(), u.packets, u.ends)
	}
}
