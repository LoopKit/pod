package pod

import (
	"io/ioutil"
	"time"

	toml "github.com/pelletier/go-toml"
	log "github.com/sirupsen/logrus"

	"github.com/avereha/pod/pkg/bluetooth"
	"github.com/avereha/pod/pkg/response"
)

type PODState struct {
	LTK       []byte `toml:"ltk"`
	EapAkaSeq uint64 `toml:"eap_aka_seq"`

	Id []byte `toml:"id"` // 4 byte

	MsgSeq   uint8  `toml:"msg_seq"`   // TODO: is this the same as nonceSeq?
	CmdSeq   uint8  `toml:"cmd_seq"`   // TODO: are all those 3 the same number ???
	NonceSeq uint64 `toml:"nonce_seq"` // or 16?

	LastProgSeqNum uint8 `toml:"last_prog_seq"`

	NoncePrefix []byte `toml:"nonce_prefix"`
	CK          []byte `toml:"ck"`

	PodProgress    response.PodProgress
	ActivationTime time.Time `toml:"activation_time"`

	Reservoir        uint16 `toml:"reservoir"`
	ActiveAlertSlots uint8  `toml:"alerts"`
	FaultEvent       uint8  `toml:"fault"`
	FaultTime        uint16 `toml:"fault_time"`
	Delivered        uint16 `toml:"delivered"`

	// Basal and temp basal are delivered as time passes, as a pod's pump
	// gives them: BasalSchedule is the programmed schedule in pulses per
	// half hour from ScheduleOrigin, TempBasalPulses a temp basal's pulses
	// per half hour, and CountedAt when delivery was last counted, with
	// PulseFraction the part of a pulse not yet given.
	BasalSchedule   []uint16  `toml:"basal_schedule"`
	ScheduleOrigin  time.Time `toml:"schedule_origin"`
	TempBasalPulses float64   `toml:"temp_basal_pulses"`
	CountedAt       time.Time `toml:"counted_at"`
	PulseFraction   float64   `toml:"pulse_fraction"`

	// FaultBolusRemaining is the bolus a fault left undelivered. A faulted
	// pod keeps reporting it, however late it is read.
	FaultBolusRemaining uint16 `toml:"fault_bolus_remaining"`

	// ResetAt is when a reset fault restarted the pod's counters.
	ResetAt time.Time `toml:"reset_at"`

	TriggerTimes [8]uint16 `toml:"trigger_times"`

	// At some point these could be replaced with details
	// of each kind of delivery (volume, start time, schedule, etc)
	BolusEnd            time.Time `toml:"bolus_end"`
	BolusCanceledAt     time.Time `toml:"bolus_canceled_at"`
	TempBasalEnd        time.Time `toml:"temp_basal_end"`
	ExtendedBolusActive bool      `toml:"extended_bolus_active"`
	BasalActive         bool      `toml:"basal_active"`

	// PeripheralID is the identifier the iOS Simulator transport gives the pod.
	PeripheralID string `toml:"peripheral_id"`

	// BleAddress is the random static address the pod serves itself from over
	// a Bluetooth adapter, so that each fresh pod is a new device to the phone.
	// It is empty in a state file written before pods had their own address,
	// and that pod keeps the adapter's address so the phone still finds it.
	BleAddress string `toml:"ble_address"`

	// Mode is the kind of pod being simulated, "dash" or "o5". It is kept
	// with the state so that restarting the simulator does not change the
	// pod the phone paired with.
	Mode string `toml:"mode"`

	// PdmId is the controller that paired the pod. An Omnipod 5
	// advertises it, and the control panel shows it.
	PdmId uint32 `toml:"pdm_id"`

	// ControllerPublic is the phone's signing key, taken from the
	// certificate it showed while pairing. An Omnipod 5 checks the
	// signature on every insulin, cancel and deactivate command against it.
	ControllerPublic []byte `toml:"controller_public"`

	// SignedRejected counts the commands refused for want of a good
	// signature. A real pod answers those with error 0x2A, and anything
	// above zero here means the phone sent one the pod would not take.
	SignedRejected uint32 `toml:"signed_rejected"`

	Filename string
}

// NewFreshState is a new pod, not yet paired.
func NewFreshState(filename string, mode bluetooth.Mode) *PODState {
	return &PODState{
		Reservoir:      150 / 0.05,
		ActivationTime: time.Now(),
		Filename:       filename,
		Mode:           string(mode),
		BleAddress:     bluetooth.RandomStaticAddress(),
	}
}

// PodMode is the kind of pod this state belongs to. A state file written
// before the simulator could be anything else holds no mode and is a DASH.
func (p *PODState) PodMode() bluetooth.Mode {
	if p.Mode == string(bluetooth.ModeO5) {
		return bluetooth.ModeO5
	}
	return bluetooth.ModeDash
}

func NewState(filename string) (*PODState, error) {
	var ret PODState
	ret.Filename = filename
	data, err := ioutil.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	err = toml.Unmarshal(data, &ret)
	if err != nil {
		return nil, err
	}
	return &ret, nil
}

func (p *PODState) Save() error {
	log.Debugf("Saving state to file: %s", p.Filename)
	data, err := toml.Marshal(p)
	if err != nil {
		return err
	}
	return ioutil.WriteFile(p.Filename, data, 0777)
}

func (p *PODState) MinutesActive() uint16 {
	return uint16(time.Now().Sub(p.ActivationTime).Round(time.Minute).Minutes())
}

// maxPodLife is when a pod stops delivering and faults with 0x1C.
const maxPodLife = 80 * time.Hour

// Count adds the basal or temp basal given since delivery was last counted:
// the temp basal while one runs, otherwise the schedule's rate for each half
// hour. Nothing is given while basal is stopped, before the cannula is in,
// after a fault, or past the pod's 80 hours.
func (p *PODState) Count(now time.Time) {
	from := p.CountedAt
	p.CountedAt = now
	if from.IsZero() || p.FaultEvent != 0 ||
		p.PodProgress < response.PodProgressRunningAbove50U || p.PodProgress > response.PodProgressRunningBelow50U {
		return
	}
	if end := p.ActivationTime.Add(maxPodLife); now.After(end) {
		now = end
	}
	for t := from; t.Before(now); {
		next := now
		var perHalfHour float64
		switch {
		case p.TempBasalEnd.After(t):
			if p.TempBasalEnd.Before(next) {
				next = p.TempBasalEnd
			}
			perHalfHour = p.TempBasalPulses
		case p.BasalActive && len(p.BasalSchedule) > 0:
			into := t.Sub(p.ScheduleOrigin)
			halfHours := int64(into / (30 * time.Minute))
			if into%(30*time.Minute) < 0 {
				halfHours-- // the half hour before the origin, not after
			}
			if boundary := p.ScheduleOrigin.Add(time.Duration(halfHours+1) * 30 * time.Minute); boundary.Before(next) {
				next = boundary
			}
			n := int64(len(p.BasalSchedule))
			perHalfHour = float64(p.BasalSchedule[((halfHours%n)+n)%n])
		}
		p.PulseFraction += perHalfHour * next.Sub(t).Seconds() / (30 * 60)
		t = next
	}
	pulses := uint16(p.PulseFraction)
	p.PulseFraction -= float64(pulses)
	if pulses > p.Reservoir {
		pulses = p.Reservoir
	}
	p.Delivered += pulses
	p.Reservoir -= pulses
}

// SetFault stops the bolus where it is, so what it left undelivered is not
// counted as delivered. Clearing the fault (0) forgets it.
func (p *PODState) SetFault(code uint8) {
	// Delivery up to the fault is counted, and none while it lasts.
	p.Count(time.Now())
	if code == 0 {
		p.FaultBolusRemaining = 0
	} else if p.FaultEvent == 0 {
		remaining := p.BolusRemaining()
		p.FaultBolusRemaining = remaining
		p.Delivered -= remaining
		p.Reservoir += remaining
		p.BolusEnd = time.Time{}
	}
	p.FaultEvent = code
	p.FaultTime = p.MinutesActive()
	if IsResetFault(code) {
		if p.ResetAt.IsZero() {
			p.ResetAt = time.Now()
		}
		// An Omnipod 5 has reported both 0x0000 and 0xFFFF; 0xFFFF sets it
		// apart from a DASH.
		p.FaultTime = 0
		if p.PodMode().IsO5() {
			p.FaultTime = 0xFFFF
		}
	} else {
		p.ResetAt = time.Time{}
	}
}

// IsResetFault is a fault that resets the pod. Its status then holds no
// fault time, nothing delivered or left undelivered, and minutes counted
// from the reset, as every reset in field reports does.
func IsResetFault(code uint8) bool {
	switch code {
	case 0x0D, 0x0E, 0x0F, 0x10, 0x12, 0x1E, 0x22, 0x34, 0x36, 0x3B, 0x4F, 0xD6, 0xD7:
		return true
	}
	return false
}

// ReportedMinutesActive is the pod's minute counter, which a reset restarts.
func (p *PODState) ReportedMinutesActive() uint16 {
	if !p.ResetAt.IsZero() {
		return uint16(time.Now().Sub(p.ResetAt).Round(time.Minute).Minutes())
	}
	return p.MinutesActive()
}

// ReportedDelivery is the delivered total and bolus remaining the pod
// reports, both of which a reset clears.
func (p *PODState) ReportedDelivery() (delivered uint16, bolusRemaining uint16) {
	if !p.ResetAt.IsZero() {
		return 0, 0
	}
	return p.DeliveredNow(), p.BolusRemaining()
}

// DeliveredNow is the pulses given so far. Delivered takes a bolus whole
// when it is programmed, so the pulses of a running bolus still to come are
// taken off.
func (p *PODState) DeliveredNow() uint16 {
	if p.FaultEvent == 0 && p.BolusEnd.After(time.Now()) {
		return p.Delivered - p.BolusRemaining()
	}
	return p.Delivered
}

// StopBolus cancels a running bolus: the pulses it had still to give are
// not given, and go back to the reservoir.
func (p *PODState) StopBolus() {
	if p.FaultEvent == 0 {
		remaining := p.BolusRemaining()
		p.Delivered -= remaining
		p.Reservoir += remaining
	}
	p.BolusEnd = time.Time{}
}

// Deactivate stops all delivery and leaves the pod inactive. A bolus still
// running is cut short, so what it left undelivered goes back to the reservoir.
// A faulted pod already stopped its bolus in SetFault.
func (p *PODState) Deactivate() {
	p.StopBolus()
	p.ExtendedBolusActive = false
	p.TempBasalEnd = time.Time{}
	p.BasalActive = false
	p.PodProgress = response.PodProgressPodInactive
}

// NOTE: only handles immediate boluses; any extended bolus is not accounted for
func (p *PODState) BolusRemaining() uint16 {
	if p.FaultEvent != 0 {
		return p.FaultBolusRemaining
	}
	now := time.Now()
	var secondsPerPulse uint16
	if p.BolusEnd.After(now) {
		// Add one so the response for a bolus command has a bolus remaining value that matches the bolus size
		bolusSecondsRemaining := uint16(p.BolusEnd.Sub(now).Seconds() + 1)
		if p.PodProgress > response.PodProgressInsertingCannula {
			secondsPerPulse = 2 // normal immediate bolus rate
		} else {
			secondsPerPulse = 1 // pod setup bolus rate
		}
		return bolusSecondsRemaining / secondsPerPulse
	} else {
		return 0
	}
}
