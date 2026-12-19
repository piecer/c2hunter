package runtime

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/packet"
)

// Keep the reader open after five packets so periodic samples are distinct
// from the final sample. Each device read returns a new cumulative value.
type samplingDropReader struct {
	countingDropSource
	reads atomic.Uint64
}

func (r *samplingDropReader) Next(ctx context.Context) (packet.Packet, error) {
	pkt, err := r.countingDropSource.Next(ctx)
	if err == io.EOF {
		<-ctx.Done()
		return packet.Packet{}, ctx.Err()
	}
	return pkt, err
}

func (r *samplingDropReader) DroppedPackets() uint64 { return r.reads.Add(1) }

func TestPipelineSamplesDropsWithoutFlushing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &samplingDropReader{}
		uploader := &uploadStub{}
		manager, err := NewBatchManager(BatchManagerConfig{Store: &batchStoreStub{}, Uploader: uploader, QueueSize: 4})
		if err != nil {
			t.Fatal(err)
		}
		pipeline, err := NewPipeline(PipelineConfig{
			SensorID: "sensor-a", JobID: "job-a", Interface: "eth0", Direction: "OUTBOUND",
			BatchMaxItems: 10, BatchMaxBytes: 64 << 10, PacketQueueSize: 8,
			IdleTimeout: time.Minute, BatchManager: manager,
			Source: func() (capture.Reader, error) { return source, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		group, err := NewCaptureGroup([]CaptureRuntime{pipeline, manager})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- group.Run(ctx) }()
		synctest.Wait()
		check := func(want uint64) {
			t.Helper()
			for range 3 {
				snap := group.Snapshot()
				if snap.ReceivedPackets != 5 || snap.DroppedPackets != want ||
					len(snap.Interfaces) != 1 || snap.Interfaces[0].DroppedPackets != want {
					t.Fatalf("want %d sampled drops, got %+v", want, snap)
				}
			}
			if reads := source.reads.Load(); reads != want {
				t.Fatalf("device reads = %d, want %d", reads, want)
			}
		}
		// Only the synctest clock advances, not wall time.
		time.Sleep(time.Second - time.Nanosecond)
		synctest.Wait()
		check(0)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		check(1)
		time.Sleep(time.Second)
		synctest.Wait()
		check(2)
		if len(uploader.snapshot()) != 0 {
			t.Fatal("unexpected batch upload before shutdown")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		check(3)
	})
}
