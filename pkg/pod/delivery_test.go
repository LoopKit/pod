package pod

import (
	"testing"
	"time"

	"github.com/avereha/pod/pkg/command"
	"github.com/avereha/pod/pkg/response"
)

// runningPod is a pod two hours in, on 1.2 U/h (12 pulses a half hour)
// around the clock, last counted at now.
func runningPod(now time.Time) *PODState {
	s := &PODState{
		PodProgress:    response.PodProgressRunningAbove50U,
		ActivationTime: now.Add(-2 * time.Hour),
		Reservoir:      2000,
		BasalActive:    true,
		ScheduleOrigin: now.Add(-10 * time.Hour),
		CountedAt:      now,
	}
	for i := 0; i < 48; i++ {
		s.BasalSchedule = append(s.BasalSchedule, 12)
	}
	return s
}

func TestBasalIsGivenAsTimePasses(t *testing.T) {
	now := time.Now()
	s := runningPod(now)
	s.Count(now.Add(30 * time.Minute))
	if s.Delivered != 12 || s.Reservoir != 2000-12 {
		t.Fatalf("half an hour at 1.2 U/h: delivered %d, reservoir %d; want 12 and %d", s.Delivered, s.Reservoir, 2000-12)
	}
}

func TestEachHalfHourGivesItsOwnRate(t *testing.T) {
	now := time.Now()
	s := runningPod(now)
	s.ScheduleOrigin = now.Add(-15 * time.Minute) // 15 minutes into half hour 0
	s.BasalSchedule[1] = 0
	s.BasalSchedule[2] = 20
	s.Count(now.Add(60 * time.Minute)) // the rest of 0, all of 1, half of 2
	if s.Delivered != 6+0+10 {
		t.Fatalf("delivered %d, want 16", s.Delivered)
	}
}

func TestCountingFromBeforeTheScheduleOrigin(t *testing.T) {
	now := time.Now()
	s := runningPod(now)
	s.ScheduleOrigin = now.Add(30 * time.Minute) // on a half hour boundary
	s.Count(now.Add(30 * time.Minute))
	if s.Delivered != 12 {
		t.Fatalf("delivered %d, want 12", s.Delivered)
	}
}

func TestATempBasalReplacesTheScheduleWhileItRuns(t *testing.T) {
	now := time.Now()
	s := runningPod(now)
	s.TempBasalEnd, s.TempBasalPulses = now.Add(30*time.Minute), 0
	s.Count(now.Add(30 * time.Minute))
	if s.Delivered != 0 {
		t.Fatalf("a zero temp basal gave %d pulses", s.Delivered)
	}
	s.Count(now.Add(60 * time.Minute))
	if s.Delivered != 12 {
		t.Fatalf("after the temp basal, delivered %d, want 12", s.Delivered)
	}
}

func TestNothingIsGivenWhileBasalIsStoppedOrFaulted(t *testing.T) {
	now := time.Now()
	s := runningPod(now)
	s.BasalActive = false
	s.Count(now.Add(time.Hour))
	if s.Delivered != 0 {
		t.Fatalf("suspended, %d pulses given", s.Delivered)
	}

	s = runningPod(now)
	s.FaultEvent = 0x14
	s.Count(now.Add(time.Hour))
	if s.Delivered != 0 {
		t.Fatalf("faulted, %d pulses given", s.Delivered)
	}
}

func TestNothingIsGivenPastEightyHours(t *testing.T) {
	now := time.Now()
	s := runningPod(now)
	s.ActivationTime = now.Add(-80*time.Hour + 30*time.Minute)
	s.Count(now.Add(2 * time.Hour))
	if s.Delivered != 12 {
		t.Fatalf("delivered %d in the pod's last half hour and after, want 12", s.Delivered)
	}
}

func TestAFaultCountsDeliveryUpToIt(t *testing.T) {
	s := runningPod(time.Now().Add(-30 * time.Minute))
	s.SetFault(0x14)
	if s.Delivered != 12 {
		t.Fatalf("delivered %d before the fault, want 12", s.Delivered)
	}
}

func TestABolusIsReportedAsItIsGiven(t *testing.T) {
	s := runningPod(time.Now())
	p := &Pod{state: s}
	p.handleCommand(&command.ProgramInsulin{TableNum: 2, Pulses: 20})

	rsp := p.getResponse(&command.GetStatus{}).(*response.GeneralStatusResponse)
	if rsp.Delivered != 0 || rsp.BolusRemaining != 20 {
		t.Fatalf("as the bolus starts, delivered %d, remaining %d; want 0 and 20", rsp.Delivered, rsp.BolusRemaining)
	}

	s.BolusEnd = time.Now().Add(-time.Second) // the bolus has run
	rsp = p.getResponse(&command.GetStatus{}).(*response.GeneralStatusResponse)
	if rsp.Delivered != 20 || rsp.BolusRemaining != 0 {
		t.Fatalf("after the bolus, delivered %d, remaining %d; want 20 and 0", rsp.Delivered, rsp.BolusRemaining)
	}
}

func TestACancelledBolusGivesNoMore(t *testing.T) {
	s := runningPod(time.Now())
	s.Delivered, s.Reservoir = 100, 1900
	s.BolusEnd = time.Now().Add(19500 * time.Millisecond) // 10 pulses still to come

	s.StopBolus()

	if s.Delivered != 90 || s.Reservoir != 1910 || s.DeliveredNow() != 90 {
		t.Fatalf("delivered %d (now %d), reservoir %d; want 90 and 1910", s.Delivered, s.DeliveredNow(), s.Reservoir)
	}
}

func TestProgrammingABasalScheduleSetsItsHalfHour(t *testing.T) {
	s := &PODState{PodProgress: response.PodProgressRunningAbove50U, Reservoir: 2000, ActivationTime: time.Now()}
	p := &Pod{state: s}
	schedule := make([]uint16, 48)
	schedule[19] = 10
	before := time.Now()
	// Half hour 19, with 723 s of it left
	p.handleCommand(&command.ProgramInsulin{TableNum: 0, Duration: 19, SecondsLeft: 723, Schedule: schedule})

	start := s.ScheduleOrigin.Add(19 * 30 * time.Minute)
	if d := before.Sub(start) - (30*time.Minute - 723*time.Second); d < -time.Second || d > time.Second {
		t.Fatalf("half hour 19 starts %v before the command, want %v", before.Sub(start), 30*time.Minute-723*time.Second)
	}
	s.Count(s.CountedAt.Add(723 * time.Second))
	if s.Delivered < 3 || s.Delivered > 4 {
		t.Fatalf("delivered %d in the 723 s left of a 10-pulse half hour, want 4", s.Delivered)
	}
}

func TestProgrammingATempBasalSetsItsRate(t *testing.T) {
	s := runningPod(time.Now())
	p := &Pod{state: s}
	p.handleCommand(&command.ProgramInsulin{TableNum: 1, Duration: 2, Schedule: []uint16{30, 30}})
	if s.TempBasalPulses != 30 || !s.TempBasalEnd.After(time.Now().Add(59*time.Minute)) {
		t.Fatalf("temp basal %v pulses a half hour until %v", s.TempBasalPulses, s.TempBasalEnd)
	}
}
