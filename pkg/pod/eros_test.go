package pod

import (
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/avereha/pod/pkg/bluetooth"
	"github.com/avereha/pod/pkg/crc"
	"github.com/avereha/pod/pkg/eros"
	"github.com/avereha/pod/pkg/response"
	"github.com/avereha/pod/pkg/rileylink"
)

// erosPhone plays Loop's side: OmnipodKit's ErosMessageTransport on top of
// RileyLinkKit's SendAndListen, through the simulated RileyLink's firmware.
type erosPhone struct {
	t        *testing.T
	fw       *rileylink.Firmware
	packet   uint8 // the next packet sequence number
	msgSeq   uint8
	lot, tid uint32
	nonce    *eros.Nonce // nil until the first resync, as in PodState
}

func (ph *erosPhone) sendAndListen(packet []byte) []byte {
	cmd := []byte{5, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x4d, 9, 0, 127} // 333 ms, 9 retries
	cmd = append(cmd, packet...)
	rsp := ph.fw.Handle(append([]byte{byte(len(cmd))}, cmd...))
	if len(rsp) < 4 || rsp[0] != 0xDD {
		ph.t.Fatalf("no packet heard: %x", rsp)
	}
	return rsp[3:]
}

// exchange is ErosMessageTransport.exchangePackets: send, and check the
// reply has the next sequence number.
func (ph *erosPhone) exchange(p eros.Packet) eros.Packet {
	p.Seq = ph.packet
	reply, err := eros.DecodePacket(ph.sendAndListen(p.Encode()))
	if err != nil {
		ph.t.Fatal(err)
	}
	if reply.Seq != (ph.packet+1)&0x1F {
		ph.t.Fatalf("reply seq %d to packet %d", reply.Seq, ph.packet)
	}
	ph.packet = (ph.packet + 2) & 0x1F
	return reply
}

// send is ErosMessageTransport.sendMessage: the message's packets, then
// the answer's, then the closing ACK that gets no reply.
func (ph *erosPhone) send(address uint32, blocks []byte) []byte {
	msg := make([]byte, 6)
	binary.BigEndian.PutUint32(msg, address)
	msg[4] = ph.msgSeq<<2 | byte(len(blocks)>>8)&0x03
	msg[5] = byte(len(blocks))
	msg = append(msg, blocks...)
	msg = append(msg, crc.CRC16(msg)...)

	var reply eros.Packet
	for first := true; len(msg) > 0; first = false {
		n := len(msg)
		if n > eros.MaxBody {
			n = eros.MaxBody
		}
		t := eros.PacketCON
		if first {
			t = eros.PacketPDM
		}
		reply = ph.exchange(eros.Packet{Address: address, Type: t, Body: msg[:n]})
		msg = msg[n:]
		if len(msg) > 0 && reply.Type != eros.PacketACK {
			ph.t.Fatalf("got %s mid-message", reply.Type)
		}
	}
	if reply.Type != eros.PacketPOD {
		ph.t.Fatalf("answered with %s", reply.Type)
	}
	answer := reply.Body
	ack := make([]byte, 4)
	binary.BigEndian.PutUint32(ack, address)
	for {
		n, ok := eros.MessageLength(answer)
		if ok && len(answer) >= n {
			break
		}
		con := ph.exchange(eros.Packet{Address: address, Type: eros.PacketACK, Body: ack})
		if con.Type != eros.PacketCON {
			ph.t.Fatalf("wanted CON, got %s", con.Type)
		}
		answer = append(answer, con.Body...)
	}
	closing := eros.Packet{Address: address, Type: eros.PacketACK, Seq: ph.packet, Body: ack}.Encode()
	if rsp := ph.fw.Handle(append([]byte{byte(13 + len(closing))}, append([]byte{5, 0, 1, 0, 0, 0, 0, 0, 0x01, 0x2c, 0, 0, 40}, closing...)...)); rsp[0] != 0xAA {
		ph.t.Fatalf("the closing ACK was answered: %x", rsp)
	}
	ph.packet = (ph.packet + 1) & 0x1F

	n, _ := eros.MessageLength(answer)
	answer = answer[:n]
	if !hexEq(crc.CRC16(answer[:n-2]), answer[n-2:]) {
		ph.t.Fatalf("answer CRC16: %x", answer)
	}
	if got := eros.MessageSeq(answer); got != (ph.msgSeq+1)&0x0F {
		ph.t.Fatalf("answer seq %d to message %d", got, ph.msgSeq)
	}
	ph.msgSeq = (ph.msgSeq + 2) & 0x0F
	return answer[6 : n-2]
}

func hexEq(a, b []byte) bool { return hex.EncodeToString(a) == hex.EncodeToString(b) }

// sendWithNonce is PodCommsSession.send for a nonce command: the current
// nonce (the fixed DASH one before any resync), and one resync on 0x14.
func (ph *erosPhone) sendWithNonce(address uint32, blocks func(nonce uint32) []byte) []byte {
	current := func() uint32 {
		if ph.nonce == nil {
			return 0x494E532E
		}
		return ph.nonce.Current()
	}
	for tries := 0; tries < 2; tries++ {
		sent, seq := current(), ph.msgSeq
		answer := ph.send(address, blocks(sent))
		if answer[0] == 0x06 && answer[2] == 0x14 {
			sync := binary.BigEndian.Uint16(answer[3:])
			sum := (sent & 0xFFFF) + uint32(crc.CRC16TableEntry(int(seq))) + (ph.lot & 0xFFFF) + (ph.tid & 0xFFFF)
			ph.nonce = eros.NewNonce(ph.lot, ph.tid, uint16(sum)^sync)
			// The resend keeps the message's sequence number.
			ph.msgSeq = seq
			continue
		}
		if ph.nonce != nil {
			ph.nonce.Advance()
		}
		return answer
	}
	ph.t.Fatal("refused twice")
	return nil
}

func unhexT(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newErosForTest(t *testing.T) (*Pod, *erosPhone) {
	state := NewFreshState(filepath.Join(t.TempDir(), "state.toml"), bluetooth.ModeEros)
	p := NewEros(state)
	ph := &erosPhone{t: t, fw: rileylink.NewFirmware(p.Radio())}
	return p, ph
}

// TestErosPairsAndPrimesLikeTheCapture runs Loop's pairing of 2026-12-12
// (the same blocks, with this pod's lot and tid) through the RileyLink.
func TestErosPairsAndPrimesLikeTheCapture(t *testing.T) {
	p, ph := newErosForTest(t)
	const addr = 0x1f013eb0

	// Assign Address.
	v := ph.send(0xffffffff, unhexT(t, "07041f013eb0"))
	if v[0] != 0x01 || v[1] != 0x15 {
		t.Fatalf("version response %x", v)
	}
	if v[8] != response.ProductIDEros {
		t.Fatalf("not an Eros")
	}
	// pod sim now always return 0.0.0 for both firmware versions for all pod types
	if !hexEq(v[2:8], []byte{0, 0, 0, 0, 0, 0}) {
		t.Fatalf("firmware versions not 0.0.0 %x", v)
	}
	if rssi := v[18] & 0x3f; rssi < 30 || rssi > 59 {
		t.Fatalf("RSSI %d is outside Loop's 30-59", rssi)
	}
	if got := binary.BigEndian.Uint32(v[19:]); got != addr {
		t.Fatalf("address %08x", got)
	}
	ph.lot, ph.tid = binary.BigEndian.Uint32(v[10:]), binary.BigEndian.Uint32(v[14:])

	// Setup Pod: the 1B answer comes back in a POD and a CON.
	setup := unhexT(t, "03131f013eb014040c0c1a081900000000000000")
	binary.BigEndian.PutUint32(setup[12:], ph.lot)
	binary.BigEndian.PutUint32(setup[16:], ph.tid)
	v = ph.send(0xffffffff, setup)
	if v[1] != 0x1b || v[16] != byte(response.PodProgressPairingCompleted) || binary.BigEndian.Uint32(v[25:]) != addr {
		t.Fatalf("setup response %x", v)
	}

	// Fault config: the first nonce is refused, the resync taken.
	s := ph.sendWithNonce(addr, func(n uint32) []byte {
		b := unhexT(t, "0806000000000000")
		binary.BigEndian.PutUint32(b[2:], n)
		return b
	})
	if s[0] != 0x1d {
		t.Fatalf("fault config answered %x", s)
	}

	// Configure alerts, then prime (two packets), as captured.
	ph.sendWithNonce(addr, func(n uint32) []byte {
		b := unhexT(t, "190a00000000783700050802")
		binary.BigEndian.PutUint32(b[2:], n)
		return b
	})
	s = ph.sendWithNonce(addr, func(n uint32) []byte {
		b := unhexT(t, "1a0e0000000002010a0101a000340034170d000208000186a0000000000000")
		binary.BigEndian.PutUint32(b[2:], n)
		return b
	})
	if got := response.PodProgress(s[1] & 0x0F); got != response.PodProgressPriming {
		t.Fatalf("progress %d after prime: %x", got, s)
	}

	// A wrong nonce later on is refused and resynced, as after a fault.
	ph.nonce.Advance()
	ph.sendWithNonce(addr, func(n uint32) []byte {
		b := unhexT(t, "1f050000000007")
		binary.BigEndian.PutUint32(b[2:], n)
		return b
	})

	// Deactivate: the pod answers, the simulator is told to exit, and the
	// pod falls silent.
	exited := false
	p.eros.deactivated = func() { exited = true }
	ph.sendWithNonce(addr, func(n uint32) []byte {
		b := unhexT(t, "1c0400000000")
		binary.BigEndian.PutUint32(b[2:], n)
		return b
	})
	if p.state.PodProgress != response.PodProgressPodInactive {
		t.Fatalf("progress %d after deactivate", p.state.PodProgress)
	}
	if !exited {
		t.Fatalf("the simulator was not told to exit after the deactivate")
	}
	status := []byte{0x1f, 0x01, 0x3e, 0xb0, ph.msgSeq << 2, 3, 0x0e, 0x01, 0x00}
	if out := p.HandleErosMessage(append(status, crc.CRC16(status)...)); out != nil {
		t.Fatalf("a deactivated pod answered %x", out)
	}
}

// TestErosFaultAnswersDetailedStatus: a faulted pod answers anything with
// the 02 detailed status carrying its fault, as the captured 0x5C pod did.
func TestErosFaultAnswersDetailedStatus(t *testing.T) {
	p, ph := newErosForTest(t)
	p.state.Id = []byte{0x1f, 0x01, 0x3e, 0xb0}
	p.state.PodProgress = response.PodProgressRunningAbove50U
	p.SetFault(0x5C)
	v := ph.send(0x1f013eb0, unhexT(t, "0e0100"))
	if v[0] != 0x02 || v[2] != 0x02 || v[10] != 0x5C {
		t.Fatalf("faulted pod answered %x", v)
	}
}

// TestRileyLinkReportsItsFirmware: Loop reads subg_rfspy 2.2 and uses the
// 2.x command layout.
func TestRileyLinkReportsItsFirmware(t *testing.T) {
	_, ph := newErosForTest(t)
	if rsp := ph.fw.Handle([]byte{1, 2}); string(rsp[1:]) != rileylink.RadioVersion || rsp[0] != 0xDD {
		t.Fatalf("GetVersion %x", rsp)
	}
	// SetSWEncoding manchester: a CodeResponse, one byte.
	if rsp := ph.fw.Handle([]byte{2, 11, 1}); len(rsp) != 1 || rsp[0] != 0xDD {
		t.Fatalf("SetSWEncoding %x", rsp)
	}
	// An idle GetPacket gets nothing now.
	if rsp := ph.fw.Handle([]byte{6, 3, 0, 0, 0, 0x27, 0x10}); rsp != nil {
		t.Fatalf("GetPacket %x", rsp)
	}
}

// TestErosLongAnswer: the pulse log Loop reads before a deactivate is
// longer than a packet many times over, so it comes back in CONs.
func TestErosLongAnswer(t *testing.T) {
	p, ph := newErosForTest(t)
	p.state.Id = []byte{0x1f, 0x01, 0x3e, 0xb0}
	p.state.PodProgress = response.PodProgressRunningAbove50U
	v := ph.send(0x1f013eb0, unhexT(t, "0e0150"))
	if v[0] != 0x02 || v[2] != 0x50 || len(v) < 3*eros.MaxBody {
		t.Fatalf("pulse log %d bytes: %x", len(v), v)
	}
}
