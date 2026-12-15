package command

import (
	"encoding/hex"
	"testing"
)

// unmarshalHex reads a 0x1a block as OmnipodKit encodes it, less its type byte.
func unmarshalHex(t *testing.T, s string) *ProgramInsulin {
	t.Helper()
	data, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := UnmarshalProgramInsulin(data[1:])
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestABasalScheduleIsReadHalfHourByHalfHour(t *testing.T) {
	// OmnipodKit's ZeroBasalScheduleTest: 1 U/h, 0 for the second half
	// hour, then 1 U/h, sent in half hour 0x13 with 723 s of it left
	c := unmarshalHex(t, "1a16494e532e00029b1316980004000a0000f00af00ad00a")
	if c.TableNum != 0 || c.Duration != 0x13 || c.SecondsLeft != 723 || c.Pulses != 4 {
		t.Fatalf("table %d, half hour %d, seconds left %d, pulses %d", c.TableNum, c.Duration, c.SecondsLeft, c.Pulses)
	}
	if len(c.Schedule) != 48 {
		t.Fatalf("%d half hours, want 48", len(c.Schedule))
	}
	for i, pulses := range c.Schedule {
		want := uint16(10)
		if i == 1 {
			want = 0
		}
		if pulses != want {
			t.Fatalf("half hour %d has %d pulses, want %d", i, pulses, want)
		}
	}
}

func TestATempBasalsAlternateHalfHoursGetTheExtraPulse(t *testing.T) {
	// OmnipodKit's TempBasalTests: 0.05 U/h for 2.5 hours
	c := unmarshalHex(t, "1a0e4e2c271701007f05384000004800")
	if c.TableNum != 1 || c.Duration != 5 {
		t.Fatalf("table %d, %d half hours", c.TableNum, c.Duration)
	}
	want := []uint16{0, 1, 0, 1, 0}
	if len(c.Schedule) != len(want) {
		t.Fatalf("schedule %v, want %v", c.Schedule, want)
	}
	for i := range want {
		if c.Schedule[i] != want[i] {
			t.Fatalf("schedule %v, want %v", c.Schedule, want)
		}
	}
}

func TestTheScheduleStopsAtTheBlocksLength(t *testing.T) {
	// A 0x16 block follows the temp basal in the same message
	c := unmarshalHex(t, "1a0eeac7941101007f01384000030003"+"160e7c000bb8000927c00bb8000927c0")
	if len(c.Schedule) != 1 || c.Schedule[0] != 3 {
		t.Fatalf("schedule %v, want [3]", c.Schedule)
	}
}
