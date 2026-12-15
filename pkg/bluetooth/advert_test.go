package bluetooth

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/paypal/gatt"
)

// advFields splits an advertising packet into its (type, value) fields.
// advBytes is the packet's used portion; AdvPacket.Bytes returns a
// fixed-size array that cannot be sliced directly.
func advBytes(a *gatt.AdvPacket) []byte {
	full := a.Bytes()
	return append([]byte(nil), full[:a.Len()]...)
}

func advFields(t *testing.T, b []byte) map[byte][]byte {
	t.Helper()
	out := map[byte][]byte{}
	for i := 0; i < len(b); {
		l := int(b[i])
		if l == 0 || i+1+l > len(b) {
			break
		}
		out[b[i+1]] = b[i+2 : i+1+l]
		i += 1 + l
	}
	return out
}

const (
	fieldAllUUID16  = 0x03
	fieldAllUUID128 = 0x07
)

// An Omnipod 5 advertises one 128-bit service UUID. The vendored gatt wrote
// every UUID into a 16-bit list whatever its length, so the phone saw a run
// of nonsense 16-bit UUIDs and never matched its pod.
func TestAdvertisingPacksA128BitUUID(t *testing.T) {
	u, err := gatt.ParseUUID(o5AdvertisementUUID(0x002A1C6C, false))
	if err != nil {
		t.Fatal(err)
	}

	a := &gatt.AdvPacket{}
	a.AppendFlags(0x06)
	a.AppendUUIDFit([]gatt.UUID{u})

	fields := advFields(t, advBytes(a))
	got, ok := fields[fieldAllUUID128]
	if !ok {
		t.Fatalf("no 128-bit UUID list in %x (fields %v)", advBytes(a), keys(fields))
	}
	if len(got) != 16 {
		t.Fatalf("the 128-bit list holds %d bytes, want 16", len(got))
	}
	if _, wrong := fields[fieldAllUUID16]; wrong {
		t.Error("a 128-bit UUID was also written into the 16-bit list")
	}

	// gatt keeps UUIDs little-endian on the wire, so the advertised bytes are
	// the UUID reversed.
	want := strings.ToUpper(hex.EncodeToString(reverseBytes(got)))
	if want != strings.ToUpper(strings.ReplaceAll(o5AdvertisementUUID(0x002A1C6C, false), "-", "")) {
		t.Errorf("advertised UUID is %s, want %s", want, o5AdvertisementUUID(0x002A1C6C, false))
	}
}

// A DASH advertises nine 16-bit UUIDs, which must still go out as a 16-bit
// list and must still fit the 31-byte packet.
func TestAdvertisingStillPacksDash(t *testing.T) {
	var uu []gatt.UUID
	for _, u := range AdvertisedServices([]byte{0x00, 0x2a, 0x1c, 0x6d}, AdvertState{}) {
		uu = append(uu, gatt.UUID16(u))
	}

	a := &gatt.AdvPacket{}
	a.AppendFlags(0x06)
	a.AppendUUIDFit(uu)

	fields := advFields(t, advBytes(a))
	got, ok := fields[fieldAllUUID16]
	if !ok {
		t.Fatalf("no 16-bit UUID list in %x (fields %v)", advBytes(a), keys(fields))
	}
	if len(got) != 2*len(uu) {
		t.Errorf("the 16-bit list holds %d bytes, want %d", len(got), 2*len(uu))
	}
	if a.Len() > 31 {
		t.Errorf("the advertisement is %d bytes, over the 31 a packet allows", a.Len())
	}
}

// An advertisement carrying a 128-bit UUID has no room left for the pod's
// name, so the name belongs in the scan response and the packet must still
// fit.
func TestO5AdvertisementFitsWithoutTheName(t *testing.T) {
	u, _ := gatt.ParseUUID(o5AdvertisementUUID(0x002A1C6C, false))
	a := &gatt.AdvPacket{}
	a.AppendFlags(0x06)
	a.AppendUUIDFit([]gatt.UUID{u})

	if n := a.Len(); n > 31 {
		t.Fatalf("the advertisement is %d bytes, over the 31 a packet allows", n)
	}
}

func keys(m map[byte][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, hex.EncodeToString([]byte{k}))
	}
	return out
}

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// A DASH's scan response carries its manufacturer data under Insulet's
// company ID, with the status word where OmnipodKit reads it, 7 bytes from
// the end, and fits the 31 bytes a scan response allows.
func TestDashScanResponseCarriesTheStatusWord(t *testing.T) {
	scan := AdvertState{Fault: 0x14}.ScanResponse()
	if len(scan) > 31 {
		t.Fatalf("the scan response is %d bytes, over the 31 a packet allows", len(scan))
	}
	fields := advFields(t, scan)
	mfg, ok := fields[0xFF]
	if !ok || len(fields) != 1 {
		t.Fatalf("scan response %x has fields %v, want only manufacturer data", scan, keys(fields))
	}
	if mfg[0] != 0x60 || mfg[1] != 0x03 {
		t.Fatalf("company ID %02x%02x, want Insulet's 6003", mfg[0], mfg[1])
	}
	if word := mfg[len(mfg)-7 : len(mfg)-3]; !bytes.Equal(word, []byte{0x00, 0x14, 0x14, 0x00}) {
		t.Fatalf("status word %x, want 00141400 for an occlusion", word)
	}
	if !bytes.Equal(mfg[2:], AdvertState{Fault: 0x14}.ManufacturerData()[2:]) {
		t.Fatalf("manufacturer data %x differs from the iOS Simulator transport's past the company ID", mfg)
	}
}
