package eros

import (
	"bytes"
	"encoding/binary"
	"sync"

	log "github.com/sirupsen/logrus"
)

// Handler answers one whole message from the phone (address to CRC16) with
// the pod's whole message, or nil to stay silent.
type Handler func(msg []byte) []byte

// Link is the pod's half of the packet exchange (the counterpart of
// OmnipodKit's ErosMessageTransport). Every phone packet gets at most one
// packet back, with the next sequence number:
//
//   - a PDM or CON that leaves the phone's message unfinished gets an ACK;
//   - the one that finishes it gets the first packet of the answer, a POD;
//   - an ACK gets the next CON of the answer while there is more of it,
//     and nothing once the answer is all out: that is the phone's closing
//     ACK, which it repeats until the pod has been quiet for 300 ms.
//
// A packet the phone sends again, because it did not hear the pod, gets
// the same reply again without the message being handled twice.
type Link struct {
	mu       sync.Mutex
	handle   Handler
	accepts  func(address uint32) bool
	inbound  []byte // the phone's message so far
	outbound []byte // what is left of the pod's answer
	lastIn   []byte // the last packet heard, as sent
	lastOut  []byte // the reply to it, nil for none
	replyTo  uint32 // the packet address replies go to
	ackBody  uint32 // the address an ACK from the pod carries
}

// NewLink serves handle on the packets for which accepts says the address
// is this pod's: 0xFFFFFFFF while pairing, the assigned address after.
func NewLink(handle Handler, accepts func(address uint32) bool) *Link {
	return &Link{handle: handle, accepts: accepts}
}

// Receive takes one packet off the air and returns the pod's reply, or nil
// when the pod would say nothing (not addressed to it, garbled, or the
// phone's closing ACK).
func (l *Link) Receive(raw []byte) []byte {
	l.mu.Lock()
	defer l.mu.Unlock()

	p, err := DecodePacket(raw)
	if err != nil {
		log.Debugf("pkg eros; ignoring a packet: %s: %x", err, raw)
		return nil
	}
	if !l.accepts(p.Address) {
		log.Debugf("pkg eros; ignoring a packet for %08x", p.Address)
		return nil
	}
	if l.lastIn != nil && bytes.Equal(raw, l.lastIn) {
		// The phone did not hear the reply, so it is the same exchange.
		log.Debugf("pkg eros; repeated packet %s, replying again", p)
		return l.lastOut
	}
	log.Tracef("pkg eros; <- %s", p)
	l.lastIn = append([]byte(nil), raw...)
	l.lastOut = l.reply(p)
	if l.lastOut != nil {
		if out, err := DecodePacket(l.lastOut); err == nil {
			log.Tracef("pkg eros; -> %s", out)
		}
	}
	return l.lastOut
}

func (l *Link) reply(p Packet) []byte {
	next := (p.Seq + 1) & 0x1F
	switch p.Type {
	case PacketPDM:
		l.inbound = append([]byte(nil), p.Body...)
		l.outbound = nil
		l.replyTo = p.Address
		return l.received(next)
	case PacketCON:
		if l.inbound == nil {
			log.Debugf("pkg eros; CON with no message started, ignored")
			return nil
		}
		l.inbound = append(l.inbound, p.Body...)
		return l.received(next)
	case PacketACK:
		if len(l.outbound) == 0 {
			// The phone's closing ACK: the answer is all out.
			return nil
		}
		return l.sendChunk(PacketCON, next)
	}
	log.Debugf("pkg eros; ignoring a %s packet", p.Type)
	return nil
}

// received answers the packet that brought the phone's message to here.
func (l *Link) received(seq uint8) []byte {
	if len(l.inbound) >= 4 {
		l.ackBody = binary.BigEndian.Uint32(l.inbound)
	}
	n, ok := MessageLength(l.inbound)
	if !ok || len(l.inbound) < n {
		ack := make([]byte, 4)
		binary.BigEndian.PutUint32(ack, l.ackBody)
		return Packet{Address: l.replyTo, Type: PacketACK, Seq: seq, Body: ack}.Encode()
	}
	msg := l.inbound[:n]
	l.inbound = nil
	answer := l.handle(msg)
	if answer == nil {
		return nil
	}
	l.outbound = answer
	return l.sendChunk(PacketPOD, seq)
}

func (l *Link) sendChunk(t PacketType, seq uint8) []byte {
	n := len(l.outbound)
	if n > MaxBody {
		n = MaxBody
	}
	body := l.outbound[:n]
	l.outbound = l.outbound[n:]
	return Packet{Address: l.replyTo, Type: t, Seq: seq, Body: body}.Encode()
}

// Reset forgets an exchange in progress, as a pod's radio does when it
// goes back to listening for a new one.
func (l *Link) Reset() {
	l.mu.Lock()
	l.inbound, l.outbound, l.lastIn, l.lastOut = nil, nil, nil, nil
	l.mu.Unlock()
}
