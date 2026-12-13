package rileylink

import (
	"sync"

	log "github.com/sirupsen/logrus"
)

// The RileyLink's GATT profile (RileyLinkBLEKit/PeripheralManager+RileyLink.swift).
const (
	MainServiceUUID     = "0235733B-99C5-4197-B856-69219C2A3845"
	DataCharUUID        = "C842E849-5028-42E2-867C-016ADADA9155"
	ResponseCountUUID   = "6E6C7910-B89E-43A5-A0FE-50C5E2B81F4A"
	CustomNameCharUUID  = "D93B2AF0-1E28-11E4-8C21-0800200C9A66"
	TimerTickCharUUID   = "6E6C7910-B89E-43A5-78AF-50C5E2B86F7E"
	FirmwareVersionUUID = "30D99DC9-7C91-4295-A051-0A104D238CF2"
	LEDModeCharUUID     = "C6D84241-F1A7-4F9C-A25F-FCE16732F14E"
	BatteryServiceUUID  = "180F"
	BatteryLevelUUID    = "2A19"
)

// Server is the RileyLink as the phone sees it over BLE, apart from the
// transport. The phone writes a command to the data characteristic; when
// the response is ready the RileyLink bumps the response count, which the
// phone is notified of, and the phone reads the data characteristic
// (BLE firmware 2 and later: one response per command).
type Server struct {
	fw *Firmware

	mu       sync.Mutex
	response []byte
	count    uint8
	name     string
	ledMode  byte
	notify   func(count uint8) // set by the transport while the phone listens
	onRename func(name string)

	commands chan []byte
}

// NewServer runs fw behind the RileyLink's characteristics, named name.
// onRename, when not nil, keeps a name the phone gives it.
func NewServer(fw *Firmware, name string, onRename func(name string)) *Server {
	s := &Server{fw: fw, name: name, onRename: onRename, commands: make(chan []byte, 8)}
	fw.SetPost(s.respond)
	go func() {
		for c := range s.commands {
			if rsp := fw.Handle(c); rsp != nil {
				s.respond(rsp)
			}
		}
	}()
	return s
}

// WriteData is the phone's write to the data characteristic. The firmware
// handles commands one at a time, after the write itself has been
// answered, as a RileyLink does: a SendAndListen can take seconds.
func (s *Server) WriteData(b []byte) {
	log.Tracef("pkg rileylink; <- %x", b)
	// A command cuts an idle GetPacket short at once, not when its turn
	// in the queue comes.
	s.fw.interruptListen()
	s.commands <- append([]byte(nil), b...)
}

func (s *Server) respond(rsp []byte) {
	s.mu.Lock()
	s.response = rsp
	s.count++
	c, notify := s.count, s.notify
	s.mu.Unlock()
	log.Tracef("pkg rileylink; -> %x", rsp)
	if notify != nil {
		notify(c)
	} else {
		log.Warnf("pkg rileylink; the phone is not listening for responses")
	}
}

// ReadData is the last response.
func (s *Server) ReadData() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.response
}

// ResponseCount is the count the phone is notified of.
func (s *Server) ResponseCount() uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

// SetNotify starts (or with nil, stops) response count notifications.
func (s *Server) SetNotify(notify func(count uint8)) {
	s.mu.Lock()
	s.notify = notify
	s.mu.Unlock()
}

func (s *Server) Name() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

// SetName is the phone renaming the RileyLink, which keeps the name, as a
// real one does. A name too long to advertise is refused.
func (s *Server) SetName(name string) error {
	if err := CheckName(name); err != nil {
		return err
	}
	s.mu.Lock()
	s.name = name
	onRename := s.onRename
	s.mu.Unlock()
	if onRename != nil {
		onRename(name)
	}
	return nil
}

func (s *Server) LEDMode() byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ledMode
}

func (s *Server) SetLEDMode(m byte) {
	s.mu.Lock()
	s.ledMode = m
	s.mu.Unlock()
}
