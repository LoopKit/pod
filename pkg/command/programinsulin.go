package command

import (
	"github.com/avereha/pod/pkg/response"
	log "github.com/sirupsen/logrus"
)

type ProgramInsulin struct {
	Seq      uint8
	ID       []byte
	TableNum byte
	Pulses   uint16
	Duration uint8 // Number of half hour increments; for a basal schedule, the current half hour

	// SecondsLeft is the time left in the current half hour of a basal
	// schedule.
	SecondsLeft uint16

	// Schedule is the insulin schedule table, in pulses per half hour: the
	// basal schedule's 48 half hours, or each half hour of a temp basal.
	Schedule []uint16
}

func UnmarshalProgramInsulin(data []byte) (*ProgramInsulin, error) {
	ret := &ProgramInsulin{}
	log.Debugf("ProgramInsulin, 0x1a, received, data %x", data)

	// 1a LL NNNNNNNN 02 CCCC HH SSSS PPPP 0ppp
	//    00 01020304 05 0607 08 0910 1112 1314
	ret.TableNum = data[5]
	ret.Duration = data[8]
	ret.SecondsLeft = ((uint16(data[9]) << 8) + uint16(data[10])) >> 3
	ret.Pulses = (uint16(data[11]) << 8) + uint16(data[12])

	// The schedule table runs from byte 13 to the end of the command, LL
	// bytes after the length. Each napp entry is n+1 half hours of pp
	// pulses, and with a set, every second half hour has one pulse more.
	end := 1 + int(data[0])
	if end > len(data) {
		end = len(data)
	}
	for i := 13; i+1 < end; i += 2 {
		entry := (uint16(data[i]) << 8) + uint16(data[i+1])
		halfHours, alternate, pulses := int(entry>>12)+1, entry&0x0800 != 0, entry&0x03FF
		for k := 0; k < halfHours; k++ {
			if alternate && k%2 == 1 {
				ret.Schedule = append(ret.Schedule, pulses+1)
			} else {
				ret.Schedule = append(ret.Schedule, pulses)
			}
		}
	}
	return ret, nil
}

func (g *ProgramInsulin) GetSeq() uint8 {
	return g.Seq
}

func (g *ProgramInsulin) IsResponseHardcoded() bool {
	return false
}

func (g *ProgramInsulin) DoesMutatePodState() bool {
	return true
}

func (g *ProgramInsulin) GetResponse() (response.Response, error) {
	return &response.GeneralStatusResponse{}, nil
}

func (g *ProgramInsulin) SetHeaderData(seq uint8, id []byte) error {
	g.ID = id
	g.Seq = seq
	return nil
}

func (g *ProgramInsulin) GetHeaderData() (uint8, []byte, error) {
	return g.Seq, g.ID, nil
}

func (g *ProgramInsulin) GetPayload() Payload {
	return nil
}

func (g *ProgramInsulin) GetType() Type {
	return PROGRAM_INSULIN
}
