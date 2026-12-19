package flow

import (
	"reflect"
	"testing"
)

func TestRecordQueueSlotSize(t *testing.T) {
	// Each interface preallocates a batch of inline Records, even when
	// observations are off. Compare to S02, not a repacked subset of Record.
	const s02Slot64 = 1680
	size := reflect.TypeFor[Record]().Size()
	t.Logf("queue slot: %d bytes", size)
	if reflect.TypeFor[uintptr]().Size() == 8 && size > s02Slot64 {
		t.Fatalf("record grew by %d bytes per preallocated queue slot", size-s02Slot64)
	}
}
