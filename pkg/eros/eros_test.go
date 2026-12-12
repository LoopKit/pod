package eros

import (
	"encoding/hex"
	"testing"

	"github.com/avereha/pod/pkg/crc"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pdm builds the phone's packet for a message, as ErosMessageTransport does.
func phonePackets(msg []byte, address uint32, seq uint8) [][]byte {
	var out [][]byte
	first := true
	for len(msg) > 0 {
		n := len(msg)
		if n > MaxBody {
			n = MaxBody
		}
		t := PacketCON
		if first {
			t = PacketPDM
		}
		out = append(out, Packet{Address: address, Type: t, Seq: seq, Body: msg[:n]}.Encode())
		msg = msg[n:]
		first = false
		seq = (seq + 2) & 0x1F
	}
	return out
}

func acceptAll(uint32) bool { return true }

// Captured from a real Eros pod paired by Loop, 2026-12-12.
func TestLinkMatchesCapturedPairing(t *testing.T) {
	assign := unhex(t, "ffffffff000607041f013eb08076")
	assignAnswer := unhex(t, "ffffffff041701150209000209000202000115b300271501bc1f013eb0003e")
	setup := unhex(t, "ffffffff081503131f013eb014040c0c1a0819000115b3002715018103")
	setupAnswer := unhex(t, "ffffffff0c1d011b13881008340a500209000209000203000115b3002715011f013eb0037f")

	answers := map[string][]byte{hex.EncodeToString(assign): assignAnswer, hex.EncodeToString(setup): setupAnswer}
	l := NewLink(func(msg []byte) []byte { return answers[hex.EncodeToString(msg)] }, acceptAll)

	got := l.Receive(phonePackets(assign, 0xffffffff, 0)[0])
	if want := "ffffffffe1ffffffff041701150209000209000202000115b300271501bc1f013eb0003e7d"; hex.EncodeToString(got) != want {
		t.Fatalf("assign answer\n got %x\nwant %s", got, want)
	}
	// The phone's closing ACK gets nothing back.
	if got := l.Receive(Packet{Address: 0xffffffff, Type: PacketACK, Seq: 2, Body: unhex(t, "1f013eb0")}.Encode()); got != nil {
		t.Fatalf("closing ACK answered with %x", got)
	}

	got = l.Receive(phonePackets(setup, 0xffffffff, 6)[0])
	if want := "ffffffffe7ffffffff0c1d011b13881008340a500209000209000203000115b3002715019b"; hex.EncodeToString(got) != want {
		t.Fatalf("setup answer, first packet\n got %x\nwant %s", got, want)
	}
	ack := Packet{Address: 0xffffffff, Type: PacketACK, Seq: 8, Body: unhex(t, "1f013eb0")}.Encode()
	got = l.Receive(ack)
	if want := "ffffffff891f013eb0037f2b"; hex.EncodeToString(got) != want {
		t.Fatalf("setup answer, CON\n got %x\nwant %s", got, want)
	}
	// The phone repeats an ACK it got no answer to: same CON again.
	if again := l.Receive(ack); hex.EncodeToString(again) != hex.EncodeToString(got) {
		t.Fatalf("repeated ACK got %x, want %x", again, got)
	}
}

func TestLinkAcksAMessageInTwoPackets(t *testing.T) {
	// Prime on the first pod: 37 bytes, so a PDM and a CON.
	prime := unhex(t, "1f013eb0201f1a0ef3c740ae02010a0101a000340034170d000208000186a0000000000000012f")
	status := unhex(t, "1f013eb0240a1d4400004034000003ff014a")
	handled := 0
	l := NewLink(func(msg []byte) []byte {
		handled++
		if hex.EncodeToString(msg) != hex.EncodeToString(prime) {
			t.Errorf("handled %x", msg)
		}
		return status
	}, acceptAll)
	pkts := phonePackets(prime, 0x1f013eb0, 20)
	if len(pkts) != 2 {
		t.Fatalf("%d packets", len(pkts))
	}
	if got, want := hex.EncodeToString(l.Receive(pkts[0])), "1f013eb0551f013eb0dd"; got != want {
		t.Fatalf("ACK\n got %s\nwant %s", got, want)
	}
	if got, want := hex.EncodeToString(l.Receive(pkts[1])), "1f013eb0f71f013eb0240a1d4400004034000003ff014a4c"; got != want {
		t.Fatalf("status\n got %s\nwant %s", got, want)
	}
	l.Receive(pkts[1]) // heard again: answered again, not handled again
	if handled != 1 {
		t.Fatalf("handled %d times", handled)
	}
}

func TestNonceResyncMatchesCapture(t *testing.T) {
	for _, c := range []struct {
		lot, tid uint32
		sent     uint32
		seq      uint8
		sync     uint16
		sequence []uint32
	}{
		// First pod: refused 494e532e on message 4 with FDFC, then took these.
		{71091, 2561281, 0x494e532e, 4, 0xfdfc, []uint32{0xc724b4a9, 0x0ee5444a, 0xf3c740ae, 0x25c895c3}},
		// Its deactivate: refused a03bba76 on message 2 with 653B.
		{71091, 2561281, 0xa03bba76, 2, 0x653b, []uint32{0x8009444a}},
		// Second pod.
		{71095, 2441218, 0x494e532e, 4, 0x2903, []uint32{0x9d45d79c, 0x1eecaa50, 0xdfdf6fcb, 0x39f11bb3, 0x86ee04a0, 0x0f5bce11}},
	} {
		entry := crc.CRC16TableEntry(int(c.seq))
		// The phone's side: seed = sum ^ sync.
		sum := (c.sent & 0xFFFF) + uint32(entry) + (c.lot & 0xFFFF) + (c.tid & 0xFFFF)
		seed := uint16(sum) ^ c.sync
		if got := SyncWord(c.lot, c.tid, c.sent, c.seq, seed, entry); got != c.sync {
			t.Errorf("sync word %04x, want %04x", got, c.sync)
		}
		n := NewNonce(c.lot, c.tid, seed)
		for i, want := range c.sequence {
			if got := n.Current(); got != want {
				t.Errorf("lot %d nonce %d: %08x, want %08x", c.lot, i, got, want)
			}
			n.Advance()
		}
	}
}

func TestFindNonce(t *testing.T) {
	// Basal: 1a with nonce 25c895c3, then 13.
	blocks := unhex(t, "1a1225c895c300017d1005480000f006f006f006130e0000074a0121eac00b4001c9c380")
	if n, ok := FindNonce(blocks); !ok || n != 0x25c895c3 {
		t.Fatalf("%08x %v", n, ok)
	}
	if _, ok := FindNonce(unhex(t, "0e0100")); ok {
		t.Fatal("get status has no nonce")
	}
	if _, ok := FindNonce(unhex(t, "1e0402000000")); ok {
		t.Fatal("beep config has no nonce")
	}
}
