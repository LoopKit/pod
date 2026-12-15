package pod

import (
	"testing"
	"time"

	"github.com/avereha/pod/pkg/command"
)

func TestSlowNextCommandHoldsOneStateChangingCommand(t *testing.T) {
	p := &Pod{state: &PODState{}}
	p.SlowNextCommand(100 * time.Millisecond)

	start := time.Now()
	p.holdIfSlow(&command.GetStatus{})
	if waited := time.Since(start); waited > 50*time.Millisecond {
		t.Fatalf("a status request was held %v; only commands that change the pod are", waited)
	}

	start = time.Now()
	p.holdIfSlow(&command.ProgramInsulin{TableNum: 2, Pulses: 20})
	if waited := time.Since(start); waited < 100*time.Millisecond {
		t.Fatalf("the bolus was held %v, want 100ms", waited)
	}

	start = time.Now()
	p.holdIfSlow(&command.ProgramInsulin{TableNum: 2, Pulses: 20})
	if waited := time.Since(start); waited > 50*time.Millisecond {
		t.Fatalf("the command after was held %v too", waited)
	}
}
