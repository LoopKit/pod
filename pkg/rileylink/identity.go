package rileylink

import (
	"fmt"
	"io/ioutil"
	"net"
	"os"

	toml "github.com/pelletier/go-toml"
	log "github.com/sirupsen/logrus"

	"github.com/avereha/pod/pkg/bluetooth"
)

// MaxNameLength is the longest name that fits in the scan response, which
// carries the name when the advertisement is full with the 128-bit service
// UUID: 31 bytes less the name's length and type bytes.
const MaxNameLength = 29

// Identity is what makes this RileyLink the same one to the phone from run
// to run: its Bluetooth address and its name. A real RileyLink keeps both
// for life, while pods come and go, so the identity has a file of its own,
// which -fresh leaves alone. Were the RileyLink to take the pod's address,
// each fresh pod would show up in Loop as one more RileyLink.
type Identity struct {
	Address string `toml:"ble_address"`
	// Name is a name the phone gave it or -rlname set, which it keeps. While
	// empty, the RileyLink takes DefaultName at each start, so the number
	// follows the Pi's address.
	Name string `toml:"name,omitempty"`

	filename string
}

// LoadIdentity reads the RileyLink's identity from filename, making a new
// one, with a new address, the first time.
func LoadIdentity(filename string) (*Identity, error) {
	id := &Identity{filename: filename}
	data, err := ioutil.ReadFile(filename)
	switch {
	case os.IsNotExist(err):
	case err != nil:
		return nil, err
	default:
		if err := toml.Unmarshal(data, id); err != nil {
			return nil, fmt.Errorf("%s: %w", filename, err)
		}
	}
	if _, err := bluetooth.ParseStaticAddress(id.Address); err != nil {
		if id.Address != "" {
			log.Warnf("pkg rileylink; %s: %s; giving the RileyLink a new address", filename, err)
		}
		id.Address = bluetooth.RandomStaticAddress()
		if err := id.Save(); err != nil {
			return nil, err
		}
		log.Infof("pkg rileylink; a new RileyLink, at %s, saved in %s", id.Address, filename)
	}
	return id, nil
}

// CurrentName is the name the RileyLink goes by: the one kept, or the
// default.
func (id *Identity) CurrentName() string {
	if id.Name != "" {
		return id.Name
	}
	return DefaultName()
}

// SetName keeps a name for the RileyLink.
func (id *Identity) SetName(name string) error {
	id.Name = name
	return id.Save()
}

// Save writes the identity to its file.
func (id *Identity) Save() error {
	data, err := toml.Marshal(id)
	if err != nil {
		return err
	}
	return ioutil.WriteFile(id.filename, data, 0644)
}

// CheckName says whether a name fits in the RileyLink's advertisement.
func CheckName(name string) error {
	if name == "" {
		return fmt.Errorf("the RileyLink's name is empty")
	}
	if len(name) > MaxNameLength {
		return fmt.Errorf("the RileyLink's name %q is %d bytes; it can be at most %d", name, len(name), MaxNameLength)
	}
	return nil
}

// DefaultName names the RileyLink after the last number of this machine's
// IPv4 address, ":: Fake RileyLink 98 ::" at 192.168.1.98, so that with
// several Pis the phone's list says which one each is.
func DefaultName() string {
	return NameFor(lastOctet())
}

// NameFor is the default name for a machine whose IPv4 address ends in
// octet, or without a number when there is none (octet < 0).
func NameFor(octet int) string {
	if octet < 0 {
		return ":: Fake RileyLink ::"
	}
	return fmt.Sprintf(":: Fake RileyLink %d ::", octet)
}

// lastOctet is the last number of the first IPv4 address on an interface
// that is up and not the loopback, or -1.
func lastOctet() int {
	ifaces, err := net.Interfaces()
	if err != nil {
		return -1
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					return int(ip4[3])
				}
			}
		}
	}
	return -1
}
