package eros

// Nonce is the pod's side of the Eros 32-bit nonce. An insulin, alert,
// fault-config, acknowledge or deactivate command carries one, and the pod
// carries it out only when it is the nonce the pod expects. Otherwise it
// answers error 0x14 with a sync word, from which the phone reseeds its own
// table to match the pod's (OmnipodKit's NonceState.swift and
// PodState.resyncNonce).
//
// A new pod has no seed the phone knows: the phone's first command after
// pairing carries the fixed DASH nonce 0x494E532E and a real pod refuses it
// (captured 2026-12-12 on two pods), so the resync is part of every pairing.
type Nonce struct {
	lot, tid uint32
	table    [18]uint32
	idx      uint8
}

// NewNonce is the nonce table a pod with this lot and tid starts from after
// seed: the same table the phone builds from the same three numbers.
func NewNonce(lot, tid uint32, seed uint16) *Nonce {
	n := &Nonce{lot: lot, tid: tid}
	n.table[0] = (lot & 0xFFFF) + (lot >> 16) + 0x55543DC3
	n.table[1] = (tid & 0xFFFF) + (tid >> 16) + 0xAAAAE44E
	n.table[0] += uint32(seed & 0x00FF)
	n.table[1] += uint32((seed & 0xFF00) >> 8)
	for i := 0; i < 16; i++ {
		n.table[2+i] = n.generate()
	}
	n.idx = uint8((n.table[0] + n.table[1]) & 0x0F)
	return n
}

func (n *Nonce) generate() uint32 {
	n.table[0] = (n.table[0] >> 16) + (n.table[0]&0xFFFF)*0x5D7F
	n.table[1] = (n.table[1] >> 16) + (n.table[1]&0xFFFF)*0x8CA0
	return n.table[1] + (n.table[0]&0xFFFF)<<16
}

// Current is the nonce the pod expects next.
func (n *Nonce) Current() uint32 { return n.table[2+n.idx] }

// Advance moves on once a command has used the current nonce.
func (n *Nonce) Advance() {
	nonce := n.Current()
	n.table[2+n.idx] = n.generate()
	n.idx = uint8(nonce & 0x0F)
}

// SyncWord is what the pod answers a wrong nonce with, so that the phone
// reseeds to seed: the phone takes seed = sum ^ syncWord, where sum adds the
// low halves of the nonce it sent, of its lot and tid, and the CRC16 table
// entry for the message's sequence number.
func SyncWord(lot, tid, sentNonce uint32, msgSeq uint8, seed uint16, crc16Entry uint16) uint16 {
	sum := (sentNonce & 0xFFFF) + uint32(crc16Entry) + (lot & 0xFFFF) + (tid & 0xFFFF)
	return uint16(sum) ^ seed
}

// NonceCommands are the message blocks that carry a nonce, in their 4 bytes
// after the type and length (OmnipodKit's NonceResyncableMessageBlock).
// Every nonce in one message is the same.
var NonceCommands = map[byte]bool{
	0x08: true, // fault config
	0x11: true, // acknowledge alerts
	0x19: true, // configure alerts
	0x1A: true, // set insulin schedule
	0x1C: true, // deactivate
	0x1F: true, // cancel delivery
}

// FindNonce is the nonce a message's blocks carry, if any. blocks starts
// at the first block type, after the 6-byte header and before the CRC16.
func FindNonce(blocks []byte) (nonce uint32, ok bool) {
	for i := 0; i+2 <= len(blocks); {
		t, l := blocks[i], int(blocks[i+1])
		if NonceCommands[t] && l >= 4 && i+6 <= len(blocks) {
			b := blocks[i+2:]
			return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
		}
		i += 2 + l
	}
	return 0, false
}
