package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/flowbatch"
	"c2hunter/sensor/internal/packet"
)

func TestStreamProcessBoot(t *testing.T) {
	if os.Getenv("TEST_STREAM_CHILD") == "1" {
		fmt.Println(processBootID)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestStreamProcessBoot$")
	cmd.Env = []string{"TEST_STREAM_CHILD=1"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	child, _, _ := strings.Cut(string(out), "\n")
	if !flowbatch.ValidCaptureID(child) || !flowbatch.ValidCaptureID(processBootID) || child == processBootID {
		t.Fatalf("boot not fresh: %q %q", child, processBootID)
	}
}

func TestStreamOpenFailureNoDowngrade(t *testing.T) {
	for _, how := range []string{"reject", "timeout", "cancel"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				u := &streamProbe{reject: how == "reject"}
				if !u.reject {
					u.gate = make(chan struct{})
				}
				r := &streamReader{packets: make(chan packet.Packet, 1)}
				r.packets <- testPacket(time.Now(), "pending")
				p, done := runStream(t, ctx, streamConfig(t, u, r, CaptureStream{CaptureID: streamA}))
				synctest.Wait()
				want := "ERROR"
				if how == "cancel" {
					cancel()
					want = "CANCELLED"
				}
				time.Sleep(4 * time.Second)
				synctest.Wait()
				if !r.closed || r.started || len(u.snapshot()) != 0 || len(u.ends) != 1 || u.ends[0].StopReason != want || p.Snapshot().ReceivedPackets != 0 {
					t.Fatalf("unsafe or stalled open: %+v", u.ends)
				}
				<-done
			})
		})
	}
}

func TestStreamFailedEncodeStillDeclaresSlot(t *testing.T) {
	u := &streamProbe{}
	r := &packetSourceStub{packets: []packet.Packet{testPacket(time.Now(), "data")}}
	cfg := streamConfig(t, u, r, CaptureStream{CaptureID: streamA, Budget: NewCaptureBudget(1, 0)})
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("injected encoding failure")
	p.encodeBatch = func(flowbatch.Batch) ([]byte, error) { return nil, fault }
	if err := p.Run(t.Context()); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	if len(u.ends) != 1 || u.ends[0].FinalSequence != 1 || u.ends[0].StopReason != "ERROR" || len(u.snapshot()) != 0 {
		t.Fatalf("slot reused or not declared: %+v", u.ends)
	}
	if len(p.Snapshot().CompletedJobs) != 0 {
		t.Fatal("failed stream reported as successful completion")
	}
}

// A sibling error must not stop the shared writer while a source is joining.
type faultOnSignal struct{ fail chan struct{} }

func (f faultOnSignal) Run(context.Context) error { <-f.fail; return errors.New("source failed") }

func (f faultOnSignal) Snapshot() CaptureSnapshot { return CaptureSnapshot{} }

type joinReader struct {
	release chan struct{}
	sent    bool
}

func (r *joinReader) Next(ctx context.Context) (packet.Packet, error) {
	if !r.sent {
		r.sent = true
		return testPacket(time.Now(), "data"), nil
	}
	<-ctx.Done()
	<-r.release
	return packet.Packet{}, ctx.Err()
}

func (r *joinReader) Close() error { return nil }

func TestStreamFailureDrainPreservesAcceptedSibling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		r := &joinReader{release: make(chan struct{})}
		fail := make(chan struct{})
		p, err := NewPipeline(streamConfig(t, u, r, CaptureStream{CaptureID: streamA}))
		if err != nil {
			t.Fatal(err)
		}
		g, err := NewCaptureGroup([]CaptureRuntime{p, p.manager, faultOnSignal{fail}})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- g.Run(t.Context()) }()
		synctest.Wait()
		close(fail)
		synctest.Wait()
		close(r.release)
		if err := <-done; err == nil {
			t.Fatal("missing sibling failure")
		}
		if len(u.ends) != 1 || u.ends[0].FinalSequence != 1 || len(u.snapshot()) != 1 {
			t.Fatal("manager exited before final sibling allocation")
		}
	})
}

// Raw-frame policy setup can take time after Source successfully returns.
type slowSetup struct{ packetSourceStub }

func (r *slowSetup) SetRetainRawFrame(bool) { time.Sleep(time.Second) }

func TestStreamStartedAtRecordsAcquisitionNotSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &streamProbe{}
		before := time.Now()
		r := &slowSetup{}
		c := streamConfig(t, u, r, CaptureStream{CaptureID: streamA})
		_, done := runStream(t, t.Context(), c)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(u.opens) != 1 || !u.opens[0].StartedAt.Equal(before) {
			t.Fatal("setup delay shifted start")
		}
	})
}

func TestStreamCancellationFlushesPendingEventsBeforeEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u := &streamProbe{}
		r := &streamReader{packets: make(chan packet.Packet, 8)}
		c := streamConfig(t, u, r, CaptureStream{CaptureID: streamA})
		c.BatchMaxItems = 1
		c.IdleTimeout = time.Second
		p, err := NewPipeline(c)
		if err != nil {
			t.Fatal(err)
		}
		gate := make(chan struct{})
		held := false
		p.encodeBatch = func(b flowbatch.Batch) ([]byte, error) { held = true; <-gate; return flowbatch.Encode(b) }
		g, _ := NewCaptureGroup([]CaptureRuntime{p, p.manager})
		done := make(chan error, 1)
		go func() { done <- g.Run(ctx) }()
		synctest.Wait()
		for i := range 6 {
			r.packets <- testPacket(time.Now().Add(time.Duration(i)*time.Second), "data")
		}
		synctest.Wait()
		if !held || len(r.packets) != 0 {
			close(gate)
			t.Fatal("did not hold producer with buffered events")
		}
		cancel()
		synctest.Wait()
		close(gate)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if p.Snapshot().ReceivedPackets != 6 || len(u.ends) != 1 || u.ends[0].FinalSequence != 6 || u.ends[0].StopReason != "CANCELLED" {
			t.Fatalf("buffered events lost: %+v %+v", p.Snapshot(), u.ends)
		}
	})
}

func TestStreamDoesNotRequestRawFramesWithoutPCAP(t *testing.T) {
	r := &packetSourceStub{}
	u := &streamProbe{}
	_, done := runStream(t, t.Context(), streamConfig(t, u, r, CaptureStream{CaptureID: streamA}))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r.retainRawFrame {
		t.Fatal("flow-only stream requested raw frames")
	}
}
