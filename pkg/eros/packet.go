// Package eros is the Omnipod Eros radio link, pod side: the 433 MHz packets
// a RileyLink carries between the phone and the pod, the messages they make
// up, and the 32-bit nonce Eros insulin commands carry.
//
// The RileyLink firmware does the Manchester encoding (OmnipodKit's
// ErosPodComms.configureRadio sets it), so what the phone sends and gets
// back through the RileyLink are these packets as plain bytes.
package eros

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// PacketType is the top 3 bits of a packet's 5th byte (OmnipodKit's Packet.swift).
type PacketType uint8

const (
	PacketPOD PacketType = 0b111 // the first packet of a pod's message
	PacketPDM PacketType = 0b101 // the first packet of the phone's message
	PacketCON PacketType = 0b100 // the rest of a message, either way
	PacketACK PacketType = 0b010 // "got it, go on" either way
)

func (t PacketType) String() string {
	switch t {
	case PacketPOD:
		return "POD"
	case PacketPDM:
		return "PDM"
	case PacketCON:
		return "CON"
	case PacketACK:
		return "ACK"
	}
	return fmt.Sprintf("type %03b", uint8(t))
}

// MaxBody is the most a POD, PDM or CON packet carries.
const MaxBody = 31

// Packet is one radio packet: address(4), type<<5 | sequence(5 bits), body, CRC8.
type Packet struct {
	Address uint32
	Type    PacketType
	Seq     uint8 // 0-31
	Body    []byte
}

var (
	ErrShortPacket = errors.New("packet too short")
	ErrPacketCRC   = errors.New("packet CRC8 mismatch")
)

// DecodePacket reads a packet and checks its CRC8.
func DecodePacket(b []byte) (Packet, error) {
	if len(b) < 7 {
		return Packet{}, ErrShortPacket
	}
	n := len(b)
	if CRC8(b[:n-1]) != b[n-1] {
		return Packet{}, ErrPacketCRC
	}
	return Packet{
		Address: binary.BigEndian.Uint32(b),
		Type:    PacketType(b[4] >> 5),
		Seq:     b[4] & 0x1F,
		Body:    append([]byte(nil), b[5:n-1]...),
	}, nil
}

// Encode is the packet on the wire, CRC8 included.
func (p Packet) Encode() []byte {
	out := make([]byte, 5, 6+len(p.Body))
	binary.BigEndian.PutUint32(out, p.Address)
	out[4] = byte(p.Type)<<5 | p.Seq&0x1F
	out = append(out, p.Body...)
	return append(out, CRC8(out))
}

func (p Packet) String() string {
	return fmt.Sprintf("%08x %s seq %d %x", p.Address, p.Type, p.Seq, p.Body)
}

// CRC8 is CRC-8 with polynomial 0x07 from zero, MSB first (OmnipodKit's CRC8.swift).
func CRC8(data []byte) byte {
	var crc byte
	for _, b := range data {
		crc ^= b
		for i := 0; i < 8; i++ {
			if crc&0x80 != 0 {
				crc = crc<<1 ^ 0x07
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// MessageLength is how many bytes a message takes, header and CRC16
// included, once its first 6 bytes are in: address(4), then
// follow-on(1) seq(4) length(10 bits), then the blocks and a 2-byte CRC.
// ok is false until those 6 bytes have arrived.
func MessageLength(b []byte) (n int, ok bool) {
	if len(b) < 6 {
		return 0, false
	}
	return 6 + (int(b[4]&0x03)<<8 | int(b[5])) + 2, true
}

// MessageSeq is a message's 4-bit sequence number.
func MessageSeq(b []byte) uint8 { return (b[4] >> 2) & 0x0F }
