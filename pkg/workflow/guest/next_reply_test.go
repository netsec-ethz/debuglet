// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ETH Zurich

package guest

import (
	"math"
	"net"
	"strings"
	"testing"
	"time"
)

func TestAwaitNextReplyPreservesReceiveOrderAndRequestOwnership(t *testing.T) {
	e := experimentFixture(t, "a")
	e.channels["second"] = experimentChannel{ID: "second", From: "a", To: "c", Type: "number", ResponseType: "number"}
	e.channels["reverse"] = experimentChannel{ID: "reverse", From: "b", To: "a", Type: "number", ResponseType: "number"}

	oldID := strings.Repeat("1", 32)
	currentID := strings.Repeat("2", 32)
	started := time.Now().Add(-time.Second)
	e.pending[oldID] = experimentRequest{channel: "request", peer: "b", sentAt: started}
	e.pending[currentID] = experimentRequest{channel: "second", peer: "c", sentAt: started}

	// An inbound request can reuse a locally generated ID on a different channel.
	queueExperiment(t, e, experimentIncoming(e, "b", "reverse", currentID, 1, float64(90)))
	// The new round's first response arrives before the previous round's straggler.
	queueExperiment(t, e, experimentIncoming(e, "c", "second", currentID, 1, float64(2)))
	queueExperiment(t, e, experimentIncoming(e, "b", "request", oldID, 2, float64(1)))

	for _, want := range []struct {
		id, peer, channel string
		value             float64
	}{
		{currentID, "c", "second", 2},
		{oldID, "b", "request", 1},
	} {
		observed := e.inbox[1].receivedAt
		if observed.IsZero() {
			t.Fatal("reply was buffered without a receive timestamp")
		}
		out, err := e.AwaitNextReply(nil)
		if err != nil || out["ok"] != true || out["request_id"] != want.id ||
			out["source"] != want.peer || out["channel"] != want.channel || out["value"] != want.value {
			t.Fatalf("reply %s returned %v, %v", want.id, out, err)
		}
		receivedMS, ok := out["received_at_ms"].(float64)
		if !ok || math.Abs(receivedMS-float64(observed.UnixMilli())) >= 1 {
			t.Fatalf("received_at_ms = %v, observed %v", out["received_at_ms"], observed)
		}
		elapsedMS, ok := out["elapsed_ms"].(float64)
		if !ok || math.Abs(elapsedMS-float64(observed.Sub(started))/float64(time.Millisecond)) >= 1 {
			t.Fatalf("elapsed_ms = %v, observed after %v", out["elapsed_ms"], observed.Sub(started))
		}
	}

	out, err := e.AwaitNextReply(nil)
	if err != nil || out["ok"] != false || out["error"] == "" || len(e.pending) != 0 {
		t.Fatalf("no outstanding requests: %v, %v (pending: %v)", out, err, e.pending)
	}
	out, err = e.Await(map[string]any{"source": "b", "channel": "reverse"})
	if err != nil || out["ok"] != true || out["request_id"] != currentID || out["value"] != float64(90) || e.inboxBytes != 0 {
		t.Fatalf("unrelated request lost or miscounted: %v, %v", out, err)
	}
}

func TestAwaitNextReplyTimeoutLeavesRequestAvailable(t *testing.T) {
	e := experimentFixture(t, "a")
	id := strings.Repeat("3", 32)
	e.pending[id] = experimentRequest{channel: "request", peer: "b", sentAt: time.Now()}

	// A stalled frame exercises the actual bounded receive without a guest host.
	receiver, sender := net.Pipe()
	defer receiver.Close()
	defer sender.Close()
	e.receiving = &experimentFrameReceiver{conn: receiver, expires: time.Now().Add(time.Minute)}
	out, err := e.AwaitNextReply(map[string]any{"timeout_ms": float64(1)})
	if err != nil || out["ok"] != false || out["error"] == "" || len(e.pending) != 1 {
		t.Fatalf("timeout consumed request: %v, %v", out, err)
	}
	queueExperiment(t, e, experimentIncoming(e, "b", "request", id, 1, float64(9)))
	out, err = e.AwaitNextReply(nil)
	if err != nil || out["ok"] != true || out["request_id"] != id || len(e.pending) != 0 {
		t.Fatalf("late reply unavailable after timeout: %v, %v", out, err)
	}
}
