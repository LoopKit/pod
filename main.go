package main

import (
	"flag"

	"github.com/avereha/pod/pkg/api"
	"github.com/avereha/pod/pkg/bluetooth"
	"github.com/avereha/pod/pkg/pod"
	"github.com/avereha/pod/pkg/rileylink"

	"github.com/sirupsen/logrus"
	log "github.com/sirupsen/logrus"
)

func main() {
	var stateFile = flag.String("state", "state.toml", "pod state")
	var freshState = flag.Bool("fresh", false, "start fresh. not activated, empty state")
	// if both verbose and quiet are chosen, e.g., -v -q, the verbose dominates
	var traceLevel = flag.Bool("v", false, "verbose off by default, TraceLevel")
	var infoLevel = flag.Bool("q", false, "quiet off by default, InfoLevel")
	var apiAddr = flag.String("api", ":8080", "address of the control panel and its API")
	var transport = flag.String("transport", "ble", "ble (a Linux Bluetooth adapter) or impossible (ImpossiBLE's socket, for an app in the iOS Simulator)")
	var socket = flag.String("socket", "/tmp/impossible.sock", "ImpossiBLE socket for -transport impossible")
	var hci = flag.Int("hci", -1, "Bluetooth adapter to serve the pod from: 0 for hci0, -1 for the first with LE support. An Omnipod 5 needs a Bluetooth 4.2 or later radio, so name the dongle rather than a Pi 3B's own")
	var modeName = flag.String("mode", string(bluetooth.ModeDash), "the pod to simulate: dash, o5 (Omnipod 5) or eros (Omnipod Eros, behind a simulated RileyLink)")

	flag.Parse()

	mode, err := bluetooth.ParseMode(*modeName)
	if err != nil {
		log.Fatalf("%s", err)
	}

	if *traceLevel {
		log.SetLevel(log.TraceLevel)
	} else if *infoLevel {
		log.SetLevel(log.InfoLevel)
	} else {
		log.SetLevel(log.DebugLevel)
	}

	log.SetFormatter(&logrus.TextFormatter{
		DisableQuote:  true,
		ForceColors:   true,
		FullTimestamp: true,
	})

	var state *pod.PODState
	if *freshState {
		state = pod.NewFreshState(*stateFile, mode)
	} else {
		state, err = pod.NewState(*stateFile)
		if err != nil {
			log.Fatalf("pkg pod; could not restore pod state from %s: %+v", *stateFile, err)
		}
		// The pod the phone paired with is the one in the state file. A
		// different -mode would change the pod under the phone, so it is
		// ignored; -fresh starts a new pod of whatever mode is asked for.
		if saved := state.PodMode(); saved != mode {
			log.Warnf("%s holds an %s pod; keeping it. Use -fresh to start a new %s pod",
				*stateFile, saved.Description(), mode.Description())
			mode = saved
		}
	}
	log.Infof("simulating an %s pod", mode.Description())
	if mode.IsEros() {
		runEros(state, *transport, *hci, *apiAddr)
		return
	}
	profile := bluetooth.ProfileFor(mode)
	if state.PeripheralID == "" {
		state.PeripheralID = bluetooth.PeripheralID()
	}

	log.Tracef("podId %x", state.Id)

	var attach func(*bluetooth.Ble) (bluetooth.Radio, error)
	switch *transport {
	case "ble":
		attach = func(b *bluetooth.Ble) (bluetooth.Radio, error) {
			return bluetooth.NewGattRadio(b, state.Id, *hci, state.BleAddress)
		}
	case "impossible":
		attach = func(b *bluetooth.Ble) (bluetooth.Radio, error) {
			return bluetooth.NewSimRadio(b, *socket, state.PeripheralID, state.Id)
		}
	default:
		log.Fatalf("transport %q: want ble or impossible", *transport)
	}
	ble, err := bluetooth.New(attach, profile)
	if err != nil {
		log.Fatalf("Could not start %s: %s", *transport, err)
	}

	p := pod.New(ble, state)
	go func() {
		p.StartAcceptingCommands()
	}()

	log.Info("Starting API")
	s := api.New(p)
	s.Start(*apiAddr)
}

// runEros serves an Eros pod behind a simulated RileyLink: the phone pairs
// the RileyLink as it would a real one, and the RileyLink's radio reaches
// the pod.
func runEros(state *pod.PODState, transport string, hci int, apiAddr string) {
	if transport != "ble" {
		log.Fatalf("-mode eros needs -transport ble: Loop mocks an Eros pod in the iOS Simulator")
	}
	p := pod.NewEros(state)
	state.Save()
	server := rileylink.NewServer(rileylink.NewFirmware(p.Radio()))
	if err := rileylink.ServeGATT(server, hci, state.BleAddress); err != nil {
		log.Fatalf("Could not serve the RileyLink: %s", err)
	}
	log.Info("Starting API")
	api.New(p).Start(apiAddr)
}
