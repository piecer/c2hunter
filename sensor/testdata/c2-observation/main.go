// Command c2-observation replays the Python parity test's small in-memory PCAP.
// It never opens an interface or a connection. Stdout is digest LF exact-body.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"c2hunter/sensor/internal/capture"
	"c2hunter/sensor/internal/direction"
	"c2hunter/sensor/internal/flow"
	"c2hunter/sensor/internal/flowbatch"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) != 5 {
		panic("expected capture, boot, stream and mode")
	}
	origin := flowbatch.Delivery{
		Version: flowbatch.DeliveryVersion, CaptureID: os.Args[1], BootID: os.Args[2],
		StreamEpoch: os.Args[3], Sequence: 1,
	}
	classifier, err := direction.NewClassifier(nil, nil, []string{"10.0.0.0/8"})
	check(err)
	reader, err := capture.NewOfflineReader(io.LimitReader(os.Stdin, 1<<20), "eth0", classifier)
	check(err)
	a := flow.NewAggregator("s1", origin.CaptureID, time.Minute)
	switch os.Args[4] {
	case "enabled":
		a.EnableObservations(flow.NewObservationBudget(4096, 1<<20))
	case "disabled":
	default:
		panic("unknown observation mode")
	}
	for {
		p, err := reader.Next(context.Background())
		if err == io.EOF {
			break
		}
		check(err)
		if len(a.Add(p)) != 0 {
			panic("unexpected idle expiry in parity fixture")
		}
	}
	check(reader.Close())
	batch, err := flowbatch.NewWithDelivery(a.Flush(), origin)
	check(err)
	body, _, digest, err := batch.DeliveryRequest()
	check(err)
	disk, err := flowbatch.Encode(batch)
	check(err)
	replay, err := flowbatch.Decode(disk)
	check(err)
	next, sensor, sum, err := replay.DeliveryRequest()
	check(err)
	if !bytes.Equal(body, next) || digest != sum || sensor != "s1" {
		panic("delivery changed across spool round trip")
	}
	_, err = fmt.Printf("%s\n%s", digest, body)
	check(err)
}
