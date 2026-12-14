package pod

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"

	"github.com/avereha/pod/pkg/bluetooth"
	"github.com/avereha/pod/pkg/command"
	"github.com/avereha/pod/pkg/crc"
	"github.com/avereha/pod/pkg/eros"
	"github.com/avereha/pod/pkg/response"

	log "github.com/sirupsen/logrus"
)

// An Omnipod Eros talks 433 MHz radio to a RileyLink, which the phone talks
// BLE to. The simulator plays the RileyLink (pkg/rileylink) and hands each
// packet the phone sends through it to the pod's radio link (pkg/eros),
// which hands each whole message to HandleErosMessage below. The commands
// and their answers are the ones a DASH takes, unencrypted, plus the Eros
// nonce on insulin, alert and deactivate commands.

// erosRadio is the pod's radio: its packet link and when it last heard
// the phone, for the control panel.
type erosRadio struct {
	link *eros.Link
	// deactivated runs once the pod has answered a deactivate.
	deactivated func()

	mu        sync.Mutex
	lastHeard time.Time
}

func (r *erosRadio) heardRecently() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.lastHeard.IsZero() && time.Since(r.lastHeard) < 5*time.Minute
}

// NewEros is an Eros pod; its radio is Radio().
func NewEros(state *PODState) *Pod {
	p := &Pod{
		mode:  bluetooth.ModeEros,
		state: state,
	}
	if p.state.ErosLot == 0 {
		p.state.ErosLot, p.state.ErosTid = response.LotEros, response.TidEros
	}
	p.eros = &erosRadio{deactivated: exitAfterDeactivate}
	p.eros.link = eros.NewLink(p.HandleErosMessage, p.erosAccepts)
	p.takeSnapshot()
	return p
}

// Radio is what the RileyLink's radio reaches: the pod's packet link.
func (p *Pod) Radio() *ErosRadio { return &ErosRadio{p} }

// ErosRadio takes a packet the RileyLink transmits and returns what the
// pod transmits back, or nil.
type ErosRadio struct{ p *Pod }

func (r *ErosRadio) Receive(packet []byte) []byte {
	r.p.eros.mu.Lock()
	r.p.eros.lastHeard = time.Now()
	r.p.eros.mu.Unlock()
	return r.p.eros.link.Receive(packet)
}

// erosExitDelay is how long the simulator lets the phone finish with the
// deactivate before it exits: the phone acknowledges the answer and waits
// 300 ms of quiet (ErosMessageTransport.ackUntilQuiet).
const erosExitDelay = 5 * time.Second

// exitAfterDeactivate ends the simulator, as a DASH or Omnipod 5 does once
// deactivated, after the phone has had time to hear the answer and
// acknowledge it.
func exitAfterDeactivate() {
	go func() {
		time.Sleep(erosExitDelay)
		log.Infof("pkg pod; Pod was deactivated. Use -fresh for new pod")
		log.Exit(0)
	}()
}

// erosAccepts says whether a packet's address is the pod's: the broadcast
// address while it is paired, its own address after.
func (p *Pod) erosAccepts(address uint32) bool {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	if address == 0xFFFFFFFF {
		return true
	}
	return len(p.state.Id) == 4 && binary.BigEndian.Uint32(p.state.Id) == address
}

// erosNonce is the pod's nonce table as the state file has it.
func (p *Pod) erosNonce() *eros.Nonce {
	n := eros.NewNonce(p.state.ErosLot, p.state.ErosTid, p.state.ErosNonceSeed)
	for i := 0; i < p.state.ErosNonceUses; i++ {
		n.Advance()
	}
	return n
}

// HandleErosMessage answers one message from the phone: address(4),
// follow-on/seq/length(2), command blocks, CRC16. nil is no answer.
func (p *Pod) HandleErosMessage(msg []byte) []byte {
	n := len(msg)
	if n < 8 || !bytes.Equal(crc.CRC16(msg[:n-2]), msg[n-2:]) {
		log.Warnf("pkg pod; Eros message with a bad CRC16, ignored: %x", msg)
		return nil
	}
	address := append([]byte(nil), msg[:4]...)
	seq := eros.MessageSeq(msg)
	blocks := msg[6 : n-2]
	log.Infof("pkg pod; Eros message seq %d to %x: %x", seq, address, blocks)

	p.mtx.Lock()
	defer func() {
		p.state.Save()
		p.takeSnapshot()
		p.mtx.Unlock()
		p.notifyStateChange()
	}()

	if ignoreMessages > 0 {
		ignoreMessages--
		log.Infof("pkg pod; not answering message seq %d (ignoreNextMessages)", seq)
		return nil
	}

	if p.state.Deactivated() {
		log.Infof("pkg pod; the pod is deactivated and says nothing")
		return nil
	}

	if nonce, ok := eros.FindNonce(blocks); ok {
		table := p.erosNonce()
		if !p.state.ErosNonceSynced || nonce != table.Current() {
			return p.refuseErosNonce(address, seq, nonce)
		}
		p.state.ErosNonceUses++
	}

	// The DASH parser takes the message with the framing a DASH wraps it
	// in, and parses the same blocks.
	wrapped := []byte("S0.0=")
	wrapped = append(wrapped, byte(n>>8), byte(n))
	wrapped = append(wrapped, msg...)
	wrapped = append(wrapped, ",G0.0"...)
	cmd, err := command.Unmarshal(wrapped)
	if err != nil {
		log.Errorf("pkg pod; could not read the Eros command: %s", err)
		return nil
	}
	cmdSeq, _, _ := cmd.GetHeaderData()
	p.state.CmdSeq = cmdSeq

	switch c := cmd.(type) {
	case *command.GetVersion: // 0x07, Assign Address
		p.state.Id = append([]byte(nil), c.TheOtherID...)
	case *command.SetUniqueID: // 0x03, Setup Pod
		p.state.Id = append([]byte(nil), c.GetPayload()...)
	}

	p.handleCommand(cmd)

	var rsp response.Response
	if cmd.IsResponseHardcoded() {
		rsp, err = cmd.GetResponse()
		if err != nil {
			log.Errorf("pkg pod; no answer to the Eros command: %s", err)
			return nil
		}
		switch r := rsp.(type) {
		case *response.VersionResponse:
			r.Product = p.product()
			r.Address = p.state.Id
		case *response.SetUniqueID:
			r.Product = p.product()
			r.Address = p.state.Id
		}
	} else {
		rsp = p.getResponse(cmd)
	}

	if c, ok := cmd.(*command.StopDelivery); ok && c.StopBolus {
		p.state.BolusEnd = time.Time{}
	}

	p.state.CmdSeq = (cmdSeq + 1) & 0x0F
	out, err := response.MarshalBody(rsp, p.state.CmdSeq, address)
	if err != nil {
		log.Errorf("pkg pod; could not marshal the Eros answer: %s", err)
		return nil
	}
	if _, ok := cmd.(*command.Deactivate); ok && p.eros.deactivated != nil {
		log.Infof("pkg pod; deactivated; exiting in %s, once the phone has the answer", erosExitDelay)
		p.eros.deactivated()
	}
	return out
}

// refuseErosNonce answers a wrong nonce with error 0x14 and a sync word
// from which the phone reseeds its table to the pod's new one.
func (p *Pod) refuseErosNonce(address []byte, seq uint8, sent uint32) []byte {
	var b [2]byte
	rand.Read(b[:])
	seed := binary.BigEndian.Uint16(b[:])
	sync := eros.SyncWord(p.state.ErosLot, p.state.ErosTid, sent, seq, seed, crc.CRC16TableEntry(int(seq)))
	p.state.ErosNonceSeed = seed
	p.state.ErosNonceUses = 0
	p.state.ErosNonceSynced = true
	log.Infof("pkg pod; nonce %08x is not the one expected: bad nonce, sync word %04x", sent, sync)

	p.state.CmdSeq = (seq + 1) & 0x0F
	out, err := response.MarshalBody(&response.BadNonceResponse{SyncWord: sync}, p.state.CmdSeq, address)
	if err != nil {
		log.Errorf("pkg pod; could not marshal the bad nonce answer: %s", err)
		return nil
	}
	return out
}
