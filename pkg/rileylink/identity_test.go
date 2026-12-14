package rileylink

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/avereha/pod/pkg/bluetooth"
)

// TestIdentityKeepsItsAddress: the RileyLink gets an address the first
// time and the same one after, which is what keeps a -fresh pod from
// showing up in Loop as one more RileyLink.
func TestIdentityKeepsItsAddress(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rileylink.toml")
	first, err := LoadIdentity(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bluetooth.ParseStaticAddress(first.Address); err != nil {
		t.Fatalf("new address: %s", err)
	}
	again, err := LoadIdentity(file)
	if err != nil {
		t.Fatal(err)
	}
	if again.Address != first.Address {
		t.Fatalf("address %s, then %s", first.Address, again.Address)
	}
}

// TestIdentityKeepsAName: without a name of its own the RileyLink takes the
// default each start; a name from -rlname or the phone is kept.
func TestIdentityKeepsAName(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rileylink.toml")
	id, err := LoadIdentity(file)
	if err != nil {
		t.Fatal(err)
	}
	if id.CurrentName() != DefaultName() {
		t.Fatalf("name %q, want the default %q", id.CurrentName(), DefaultName())
	}
	if err := id.SetName("Kitchen Pi"); err != nil {
		t.Fatal(err)
	}
	again, err := LoadIdentity(file)
	if err != nil {
		t.Fatal(err)
	}
	if again.CurrentName() != "Kitchen Pi" || again.Address != id.Address {
		t.Fatalf("after a rename: %+v", again)
	}
}

func TestDefaultNames(t *testing.T) {
	if got := NameFor(98); got != ":: Fake RileyLink 98 ::" {
		t.Fatalf("NameFor(98) = %q", got)
	}
	if got := NameFor(-1); got != ":: Fake RileyLink ::" {
		t.Fatalf("NameFor(-1) = %q", got)
	}
	// The longest default fits in the scan response.
	if err := CheckName(NameFor(255)); err != nil {
		t.Fatal(err)
	}
}

// TestPhoneRenames: a rename from the phone is kept, and one too long to
// advertise is refused.
func TestPhoneRenames(t *testing.T) {
	var kept string
	s := NewServer(NewFirmware(nil), "before", func(name string) { kept = name })
	if err := s.SetName("after"); err != nil || s.Name() != "after" || kept != "after" {
		t.Fatalf("rename: err %v, name %q, kept %q", err, s.Name(), kept)
	}
	if err := s.SetName(strings.Repeat("x", MaxNameLength+1)); err == nil || s.Name() != "after" {
		t.Fatalf("a name too long: err %v, name %q", err, s.Name())
	}
}
