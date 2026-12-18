// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ETH Zurich

package workflow

import (
	"strings"
	"testing"
)

func TestAwaitNextReplyRequiresOutgoingRequestReplyChannel(t *testing.T) {
	aggregator := Workflow{
		Version: 1, Name: "Receive replies", Entry: "reply",
		Nodes: []Node{{ID: "reply", Block: "await_next_reply"}},
	}
	worker := Workflow{
		Version: 1, Name: "Worker", Entry: "output",
		Nodes: []Node{{ID: "output", Block: "emit", Inputs: map[string]any{"name": "worker", "value": true}}},
	}
	if _, err := Generate(aggregator); err == nil {
		t.Fatal("accepted a reply wait in a standalone workflow")
	}
	e := Experiment{
		Version: 1, Kind: "experiment", Name: "First reply",
		Participants: []Participant{{ID: "A", Workflow: aggregator}, {ID: "B", Workflow: worker}},
		Channels:     []Channel{{ID: "task", From: "A", To: "B", Type: "number", ResponseType: "string"}},
	}
	_, program, err := GenerateParticipant(e, "A")
	if err != nil || !strings.Contains(program.Source, "experiment.AwaitNextReply(") {
		t.Fatalf("next reply block did not compile to its runtime operation: %v", err)
	}
	for _, channel := range []Channel{
		{ID: "task", From: "B", To: "A", Type: "number", ResponseType: "number"},
		{ID: "task", From: "A", To: "B", Type: "number"},
	} {
		e.Channels[0] = channel
		diagnostics := ValidateExperiment(e)
		if len(diagnostics) != 1 || diagnostics[0].Participant != "A" || diagnostics[0].Node != "reply" {
			t.Fatalf("expected a diagnostic on the aggregator wait for %+v, got %+v", channel, diagnostics)
		}
	}
}
