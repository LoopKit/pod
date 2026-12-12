// Package rileylink makes the pod simulator look like a RileyLink with an
// Eros pod in radio range. A Pi has no 433 MHz radio, so the RileyLink's
// radio is the simulated pod itself: a SendAndListen hands the packet to
// the pod and returns the pod's reply as if it had been heard.
//
// The command set and response codes are RileyLinkKit's
// (RileyLinkBLEKit/Command.swift, Response.swift); the firmware reports
// subg_rfspy 2.2 so that Loop uses the 16-bit packet delay and the
// preamble extension, as it does with current RileyLinks.
package rileylink

import (
	"encoding/binary"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Command opcodes (RileyLinkCommand).
const (
	cmdGetState         = 1
	cmdGetVersion       = 2
	cmdGetPacket        = 3
	cmdSendPacket       = 4
	cmdSendAndListen    = 5
	cmdUpdateRegister   = 6
	cmdReset            = 7
	cmdSetLEDMode       = 8
	cmdReadRegister     = 9
	cmdSetModeRegisters = 10
	cmdSetSWEncoding    = 11
	cmdSetPreamble      = 12
	cmdResetRadioConfig = 13
	cmdGetStatistics    = 14
)

// Response codes (ResponseCode).
const (
	codeRxTimeout      = 0xAA
	codeSuccess        = 0xDD
	codeInvalidParam   = 0x11
	codeUnknownCommand = 0x22
)

const (
	RadioVersion = "subg_rfspy 2.2"
	BLEVersion   = "ble_rfspy 2.0" // 2 or later: one response per command
)

// rssiByte is the RileyLink's raw RSSI, which RFPacket turns into dBm as
// byte/2 - 73: 66 reads as -40 dBm, a pod close by.
const rssiByte = 66

// Pod is the radio's far end: it takes a packet and gives back the reply
// it would transmit, or nil for none.
type Pod interface {
	Receive(packet []byte) []byte
}

// Firmware answers the commands the phone writes to the RileyLink's data
// characteristic. Each write is [length][opcode][parameters...].
type Firmware struct {
	pod Pod

	mu          sync.Mutex
	counter     uint8 // the packet counter RFPacket reports
	started     time.Time
	rx, tx      uint16
	maxSilence  time.Duration
	interrupted chan struct{} // closes when a command arrives during a GetPacket
	post        func([]byte)
}

// NewFirmware is a RileyLink whose radio reaches pod.
func NewFirmware(pod Pod) *Firmware {
	return &Firmware{pod: pod, started: time.Now(), maxSilence: 10 * time.Second}
}

// Handle carries out one command and returns the response to put in the
// data characteristic, or nil when the command gets none now: an idle
// GetPacket.
func (f *Firmware) Handle(write []byte) []byte {
	if len(write) < 2 || int(write[0]) != len(write)-1 {
		log.Warnf("pkg rileylink; malformed command %x", write)
		return []byte{codeInvalidParam}
	}
	f.interruptListen()
	op, params := write[1], write[2:]
	switch op {
	case cmdGetVersion:
		return append([]byte{codeSuccess}, RadioVersion...)
	case cmdGetState:
		return append([]byte{codeSuccess}, "OK"...)
	case cmdSendAndListen:
		return f.sendAndListen(params)
	case cmdSendPacket:
		return f.sendPacket(params)
	case cmdGetPacket:
		return f.getPacket(params)
	case cmdReadRegister:
		return []byte{codeSuccess, 0x00}
	case cmdUpdateRegister, cmdSetModeRegisters, cmdSetSWEncoding, cmdSetPreamble,
		cmdResetRadioConfig, cmdSetLEDMode, cmdReset:
		// The radio settings matter only to a real radio.
		return []byte{codeSuccess}
	case cmdGetStatistics:
		return f.statistics()
	}
	log.Warnf("pkg rileylink; unknown command %x", write)
	return []byte{codeUnknownCommand}
}

// sendAndListen: sendChannel(1) repeatCount(1) delay(2) listenChannel(1)
// timeoutMS(4) retryCount(1) preambleExtension(2) packet.
func (f *Firmware) sendAndListen(p []byte) []byte {
	const header = 1 + 1 + 2 + 1 + 4 + 1 + 2
	if len(p) <= header {
		return []byte{codeInvalidParam}
	}
	timeout := time.Duration(binary.BigEndian.Uint32(p[5:9])) * time.Millisecond
	retries := int(p[9])
	packet := p[header:]

	reply := f.transmit(packet)
	if reply == nil {
		// A real RileyLink sends and listens retries+1 times before it
		// gives up; the phone waits for that, so the pod's silence costs
		// the phone the same time it would with a real one.
		wait := timeout * time.Duration(retries+1)
		if wait > f.maxSilence {
			wait = f.maxSilence
		}
		time.Sleep(wait)
		return []byte{codeRxTimeout}
	}
	return f.heard(reply)
}

// sendPacket: sendChannel(1) repeatCount(1) delay(2) preambleExtension(2) packet.
func (f *Firmware) sendPacket(p []byte) []byte {
	const header = 1 + 1 + 2 + 2
	if len(p) <= header {
		return []byte{codeInvalidParam}
	}
	f.transmit(p[header:]) // nobody listens for the pod's reply
	return []byte{codeSuccess}
}

// getPacket listens for a packet nobody sends: the pod speaks only when
// spoken to. Loop uses it to idle-listen without waiting for the answer,
// and the next command cuts it short, so it answers nothing now and posts
// a timeout later only if no command came first.
func (f *Firmware) getPacket(p []byte) []byte {
	if len(p) < 5 {
		return []byte{codeInvalidParam}
	}
	timeout := time.Duration(binary.BigEndian.Uint32(p[1:5])) * time.Millisecond
	f.mu.Lock()
	done := make(chan struct{})
	f.interrupted = done
	post := f.post
	f.mu.Unlock()
	go func() {
		select {
		case <-time.After(timeout):
			f.mu.Lock()
			expired := f.interrupted == done
			if expired {
				f.interrupted = nil
			}
			f.mu.Unlock()
			if expired && post != nil {
				post([]byte{codeRxTimeout})
			}
		case <-done:
		}
	}()
	return nil
}

// SetPost gives the firmware a way to put a response in the data
// characteristic on its own: the end of an idle GetPacket.
func (f *Firmware) SetPost(post func([]byte)) {
	f.mu.Lock()
	f.post = post
	f.mu.Unlock()
}

func (f *Firmware) interruptListen() {
	f.mu.Lock()
	if f.interrupted != nil {
		close(f.interrupted)
		f.interrupted = nil
	}
	f.mu.Unlock()
}

func (f *Firmware) transmit(packet []byte) []byte {
	f.mu.Lock()
	f.tx++
	f.mu.Unlock()
	reply := f.pod.Receive(packet)
	if reply != nil {
		f.mu.Lock()
		f.rx++
		f.mu.Unlock()
	}
	return reply
}

// heard is a received packet as the firmware reports it: rssi, counter, data.
func (f *Firmware) heard(packet []byte) []byte {
	f.mu.Lock()
	f.counter++
	c := f.counter
	f.mu.Unlock()
	return append([]byte{codeSuccess, rssiByte, c}, packet...)
}

func (f *Firmware) statistics() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := make([]byte, 17)
	b[0] = codeSuccess
	binary.BigEndian.PutUint32(b[1:], uint32(time.Since(f.started)/time.Millisecond))
	binary.BigEndian.PutUint16(b[9:], f.rx)
	binary.BigEndian.PutUint16(b[11:], f.tx)
	return b
}
