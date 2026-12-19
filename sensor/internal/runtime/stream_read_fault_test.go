package runtime

import (
	"context"
	"fmt"
	"io"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

type retirementFaultReader struct {
	reads  chan packetEvent
	closed bool
}

func (r *retirementFaultReader) Next(ctx context.Context) (packet.Packet, error) {
	select {
	case event := <-r.reads:
		return event.packet, event.err
	case <-ctx.Done():
		return packet.Packet{}, ctx.Err()
	}
}

func (r *retirementFaultReader) Close() error { r.closed = true; return nil }

type retirementReadCase struct {
	name      string
	readErr   error
	pollFirst bool
	noPoll    bool
	shutdown  bool
	want      string
}

func TestStreamReadFaultAtRetirement(t *testing.T) {
	for _, tc := range []retirementReadCase{
		{name: "fault-before-poll", readErr: syscall.EIO, want: "ERROR"},
		{name: "fault-after-poll", readErr: syscall.EIO, pollFirst: true, want: "CANCELLED"},
		{name: "no-poll", readErr: syscall.EIO, noPoll: true, want: "ERROR"},
		{name: "shutdown-during-drain", readErr: fmt.Errorf("read: %w", syscall.EIO), shutdown: true, want: "ERROR"},
		{name: "eof-before-poll", readErr: io.EOF, want: "CANCELLED"},
		{name: "interrupted", readErr: fmt.Errorf("read: %w", context.Canceled), shutdown: true, want: "CANCELLED"},
		{name: "deadline", readErr: context.DeadlineExceeded, shutdown: true, want: "CANCELLED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkRetirementRead(t, tc) })
		})
	}
}

func checkRetirementRead(t *testing.T, tc retirementReadCase) {
	sup, u := NewSupervisor(), &streamProbe{}
	r := &retirementFaultReader{reads: make(chan packetEvent, 1)}
	start := time.Now()
	cfg := streamConfig(t, u, r, CaptureStream{CaptureID: streamB, StartTime: start, EndTime: start.Add(time.Minute)})
	cfg.BatchMaxItems, cfg.IdleTimeout, cfg.IdleTicks = 1, time.Second, make(chan time.Time)
	p := retirementPipeline(t, cfg)
	gate := make(chan struct{})
	held := false
	p.encodeBatch = func(b flowbatch.Batch) ([]byte, error) {
		held = true
		<-gate
		return flowbatch.Encode(b)
	}
	if err := sup.Apply(1, []CaptureRuntime{p, p.manager}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()
	r.reads <- packetEvent{packet: testPacket(start, "first")}
	synctest.Wait()
	time.Sleep(1100 * time.Millisecond)
	r.reads <- packetEvent{packet: testPacket(time.Now(), "second")}
	synctest.Wait()
	if !held {
		close(gate)
		t.Fatal("second dispatch did not stall in encoding")
	}
	orderRetirementRead(t, tc, sup, p, r)
	if tc.shutdown {
		cancel() // Either the consumer or the post-join drain can receive the fault.
		synctest.Wait()
	}
	close(gate)
	synctest.Wait()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !r.closed || len(u.ends) != 1 || u.ends[0].Validate() != nil || u.ends[0].FinalSequence != 2 || len(u.snapshot()) != 2 || p.Snapshot().ReceivedPackets != 2 {
		t.Fatalf("lost earlier packets or incomplete shutdown: %+v %+v", p.Snapshot(), u.ends)
	}
	if got := u.ends[0].StopReason; got != tc.want {
		t.Errorf("wire reason %s, want %s", got, tc.want)
	}
	if tc.want == "ERROR" && !strings.Contains(p.Snapshot().LastError, syscall.EIO.Error()) {
		t.Errorf("lost source failure: %q", p.Snapshot().LastError)
	}
}

func orderRetirementRead(t *testing.T, tc retirementReadCase, sup *Supervisor, p *Pipeline, r *retirementFaultReader) {
	t.Helper()
	// Revoked readiness alone does not prove that the FIFO accepted the error.
	check := func(sent uint64, queued int, terminal bool) {
		synctest.Wait()
		p.handoffs.mu.Lock()
		n := p.handoffs.sent
		p.handoffs.mu.Unlock()
		if n != sent || len(p.handoffs.slots) != queued || p.streamTerminal() != terminal {
			t.Errorf("unexpected handoffs: sent=%d queued=%d terminal=%v", n, len(p.handoffs.slots), p.streamTerminal())
		}
	}
	check(2, 0, false)
	if !tc.pollFirst {
		r.reads <- packetEvent{err: tc.readErr}
		check(3, 1, true)
	}
	if !tc.noPoll {
		requestRetirement(sup)
		if len(p.streamRetire) != 1 {
			t.Error("empty poll did not queue while dispatch was held")
		}
	}
	if tc.pollFirst {
		r.reads <- packetEvent{err: tc.readErr}
		check(3, 1, true)
	}
}
