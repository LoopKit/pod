package pod

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/avereha/pod/pkg/aid"
	"github.com/avereha/pod/pkg/bluetooth"
	"github.com/avereha/pod/pkg/command"
	"github.com/avereha/pod/pkg/eap"
	"github.com/avereha/pod/pkg/message"
	"github.com/avereha/pod/pkg/pair"

	"github.com/avereha/pod/pkg/encrypt"
	"github.com/avereha/pod/pkg/response"

	"github.com/davecgh/go-spew/spew"
	log "github.com/sirupsen/logrus"
)

type PodMsgBody struct {
	// This contains the decrypted message body
	//   MsgBodyCommand: incoming after stripping off address and crc
	//   MsgBodyResponse: outgoing before adding address and crc
	//      not sure how to get this to this level and don't really need it
	//   DeactivateFlag: set to true once 0x1c input is detected
	MsgBodyCommand []byte
	// MsgBodyResponse []byte
	DeactivateFlag bool
}

type Pod struct {
	ble            *bluetooth.Ble
	state          *PODState
	aid            *aid.Store
	mtx            sync.Mutex
	webMessageHook func([]byte)

	// snapshot is the state as of the last completed command, for the
	// status page: mtx is held while a command waits for the phone's ACK.
	snapMtx  sync.Mutex
	snapshot PODState
}

// Once one of these are set, the next command will crash the executable.
var crashBeforeProcessingCommand bool
var crashAfterProcessingCommand bool
var ignoreMessages int
var hangUpMessages int
var hangUpAfterAnswering bool

func New(ble *bluetooth.Ble, state *PODState) *Pod {
	ret := &Pod{
		ble:   ble,
		state: state,
		aid:   aid.NewStore(),
	}
	ret.takeSnapshot()
	return ret
}

func (p *Pod) SetWebMessageHook(hook func([]byte)) {
	p.webMessageHook = hook
}

func (p *Pod) GetPodStateJson() ([]byte, error) {
	p.mtx.Lock()
	data, error := json.Marshal(p.state)
	p.mtx.Unlock()

	return data, error
}

func (p *Pod) notifyStateChange() {
	if p.webMessageHook != nil {
		data, err := p.GetPodStateJson()
		if err != nil {
			log.Error(err)
		} else {
			p.webMessageHook(data)
		}
	} else {
		log.Infof("No webMessageHook")
	}
}

func (p *Pod) StartAcceptingCommands() {
	log.Infof("pkg pod; Listening for commands")
	firstCmd, _ := p.ble.ReadCmd()
	log.Infof("pkg pod; got first command: as string: %s", firstCmd)
	if pdmId, ok := bluetooth.O5PdmIdFromHello(firstCmd); ok {
		log.Infof("pkg pod; HELLO from controller %08x", pdmId)
		if p.isO5() && p.state.LTK != nil {
			// A paired Omnipod 5 puts its controller's id in the one service
			// UUID it advertises, so the phone can find its own pod. An
			// unpaired one keeps advertising as pairable until pairing
			// completes, so a phone that abandons the exchange can find it
			// again.
			p.mtx.Lock()
			p.state.PdmId = pdmId
			p.mtx.Unlock()
			p.ble.SetPdmId(pdmId)
		}
	}

	p.ble.StartMessageLoop()

	if p.state.LTK != nil { // paired, just establish new session
		p.EapAka()
	} else {
		p.StartActivation() // not paired, get the LTK
	}
}

// readSetup waits for the phone's next pairing or session message. A new
// connection abandons the exchange: the phone starts over on it.
func (p *Pod) readSetup() (*message.Message, bool) {
	for {
		msg, _, didReconnect := p.ble.ReadMessageWithTimeout(time.Minute)
		if didReconnect {
			log.Infof("pkg pod; new connection — starting over")
			go p.StartAcceptingCommands()
			return nil, false
		}
		if msg != nil {
			return msg, true
		}
	}
}

// isO5 says whether this pod is simulating an Omnipod 5.
func (p *Pod) isO5() bool { return p.ble.Profile().Mode.IsO5() }

// product is what the pod reports in its version responses.
func (p *Pod) product() response.Product {
	if p.isO5() {
		return response.Omnipod5Product()
	}
	return response.DashProduct()
}

// startOver hangs up on a phone whose message the pod can't use. The phone
// reconnects and sets up a new session.
func (p *Pod) startOver(format string, args ...interface{}) {
	log.Errorf("pkg pod; "+format+"; hanging up", args...)
	p.ble.ShutdownConnection()
	go p.StartAcceptingCommands()
}

func (p *Pod) StartActivation() {
	if p.isO5() {
		p.startO5Activation()
		return
	}

	pair := &pair.Pair{}
	msg, ok := p.readSetup()
	if !ok {
		return
	}
	if err := pair.ParseSP1SP2(msg); err != nil {
		p.startOver("error parsing SP1SP2 %s", err)
		return
	}
	// read PDM public key and nonce
	if msg, ok = p.readSetup(); !ok {
		return
	}
	if err := pair.ParseSPS1(msg); err != nil {
		p.startOver("error parsing SPS1 %s", err)
		return
	}

	msg, err := pair.GenerateSPS1()
	if err != nil {
		log.Fatal(err)
	}
	// send POD public key and nonce
	p.ble.WriteMessage(msg)

	// read PDM conf value
	if msg, ok = p.readSetup(); !ok {
		return
	}
	if err := pair.ParseSPS2(msg); err != nil {
		p.startOver("error parsing SPS2 %s", err)
		return
	}

	// send POD conf value
	msg, err = pair.GenerateSPS2()
	if err != nil {
		log.Fatal(err)
	}
	p.ble.WriteMessage(msg)

	// receive SP0GP0 constant from PDM
	if msg, ok = p.readSetup(); !ok {
		return
	}
	err = pair.ParseSP0GP0(msg)
	if err != nil {
		p.startOver("could not parse SP0GP0: %s", err)
		return
	}

	// send P0 constant
	msg, err = pair.GenerateP0()
	if err != nil {
		log.Fatal(err)
	}
	p.ble.WriteMessage(msg)

	p.state.LTK, err = pair.LTK()
	if err != nil {
		log.Fatalf("pkg pod; could not get LTK %s", err)
	}
	log.Infof("pkg pod; LTK %x", p.state.LTK)
	p.state.EapAkaSeq = 0 // the controller's first session uses SQN 1
	p.state.Save()

	p.EapAka()
}

func (p *Pod) EapAka() {

	var session *eap.EapAkaChallenge
	var msg *message.Message
	var ok bool
	for {
		session = eap.NewEapAkaChallenge(p.state.LTK, p.state.EapAkaSeq)
		if msg, ok = p.readSetup(); !ok {
			return
		}
		if err := session.ParseChallenge(msg); err != nil {
			p.startOver("error parsing the EAP-AKA challenge: %s", err)
			return
		}
		fresh, err := session.CheckSqn()
		if err != nil {
			p.startOver("error checking the EAP-AKA challenge: %s", err)
			return
		}
		if fresh {
			break
		}
		// Another controller has had a session since this one's last: tell it our SQN.
		// It retries on the same connection with the next one.
		log.Infof("pkg pod; EAP-AKA SQN %d is not past %d; sending a synchronization failure", session.Sqn, p.state.EapAkaSeq)
		if msg, err = session.GenerateSynchronizationFailure(); err != nil {
			log.Fatalf("pkg pod; error generating the eap-aka synchronization failure: %s", err)
		}
		p.ble.WriteMessage(msg)
	}

	msg, err := session.GenerateChallengeResponse()
	if err != nil {
		log.Fatalf("pkg pod; error generating the eap-aka challenge response")
	}
	p.ble.WriteMessage(msg)

	if msg, ok = p.readSetup(); !ok {
		return
	}
	log.Debugf("pkg pod; success? %x", msg.Payload) // TODO: figure out how error looks like
	err = session.ParseSuccess(msg)
	if err != nil {
		p.startOver("error parsing the EAP-AKA Success packet: %s", err)
		return
	}
	p.state.CK, p.state.NoncePrefix = session.CKNoncePrefix()

	p.state.NonceSeq = 1
	p.state.MsgSeq = 1
	p.state.EapAkaSeq = session.Sqn
	log.Infof("pkg pod; got CK: %x", p.state.CK)
	log.Infof("pkg pod; got NONCE: %x", p.state.NoncePrefix)
	log.Infof("pkg pod; using NONCE SEQ: %d", p.state.NonceSeq)
	log.Infof("pkg pod; EAP-AKA session SQN: %d", p.state.EapAkaSeq)

	err = p.state.Save()
	if err != nil {
		log.Fatalf("pkg pod; Could not save the pod state: %s", err)
	}
	p.mtx.Lock()
	p.takeSnapshot()
	p.mtx.Unlock()

	// initialize pMsg
	var pMsg PodMsgBody
	pMsg.MsgBodyCommand = make([]byte, 16)
	pMsg.DeactivateFlag = false
	log.Tracef("pkd pod; pMsg initialized: %+v", pMsg)

	p.CommandLoop(pMsg)
}

func (p *Pod) CommandLoop(pMsg PodMsgBody) {
	var lastMsgSeq uint8 = 0
	var data []byte = make([]byte, 4)
	var n int = 0
	for {
		if pMsg.DeactivateFlag {
			log.Infof("pkg pod; Pod was deactivated. Use -fresh for new pod")
			time.Sleep(1 * time.Second)
			log.Exit(0)
		}
		log.Infof("pkg pod;   *** Waiting for the next command ***")
		msg, didTimeout, didReconnect := p.ble.ReadMessageWithTimeout(3 * time.Minute)
		if didReconnect {
			// The phone dropped the link and came back. The message loop was
			// stopped by the CentralConnected handler, so hand off to a fresh
			// StartAcceptingCommands, which restarts it and renegotiates the
			// EAP-AKA session over the new connection.
			log.Infof("pkg pod; new connection — re-establishing session")
			go func() {
				p.StartAcceptingCommands()
			}()
			return
		}
		if didTimeout {
			// A pod being activated holds its connection: the user is
			// filling, priming, attaching and inserting it, which takes
			// longer than this, and a real pod does not hang up partway
			// through. Only a pod that is running drops an idle link, the
			// way some DASH pods do every few minutes.
			p.mtx.Lock()
			activating := p.state.PodProgress < response.PodProgressRunningAbove50U
			p.mtx.Unlock()
			if activating {
				log.Infof("pkg pod; idle while being activated — holding the connection")
				continue
			}
			p.ble.ShutdownConnection()
			go func() {
				p.StartAcceptingCommands()
			}()
			return
		}
		log.Tracef("pkg pod; got command message: %s", spew.Sdump(msg))

		p.mtx.Lock()
		ignore := ignoreMessages > 0
		if ignore {
			ignoreMessages--
		}
		p.mtx.Unlock()
		if ignore {
			log.Infof("pkg pod; ignoring message seq %d (ignoreNextMessages)", msg.SequenceNumber)
			continue
		}

		p.mtx.Lock()
		hangUp := hangUpMessages > 0
		if hangUp {
			hangUpMessages--
		}
		hangUpAfter := hangUp && hangUpAfterAnswering
		p.mtx.Unlock()
		if hangUp && !hangUpAfter {
			log.Infof("pkg pod; hanging up on message seq %d without answering (hangUpOnNextMessages)", msg.SequenceNumber)
			p.ble.HangUp()
			go p.StartAcceptingCommands()
			return
		}

		if msg.SequenceNumber == lastMsgSeq {
			// this is a retry because we did not answer yet
			// ignore duplicate commands/mesages
			continue
		}
		lastMsgSeq = msg.SequenceNumber

		// Lock mutex before we start using/modifying state
		p.mtx.Lock()

		// A signed message's signature covers its header and its payload
		// while that is still encrypted, so both have to be taken now:
		// decrypting replaces the payload in place.
		msgType, signature, signingInput := msg.Type, msg.Signature, msg.SigningInput()

		decrypted, err := encrypt.DecryptMessage(p.state.CK, p.state.NoncePrefix, p.state.NonceSeq, msg)
		if err != nil {
			p.mtx.Unlock()
			p.startOver("could not decrypt message: %s", err)
			return
		}
		p.state.NonceSeq++

		// An Omnipod 5 is sent its setup commands on this same transport
		// before it is set up. They are not command blocks, and their
		// payloads are short ASCII — "G3.12" is five bytes — so this has to
		// come before the command-length guard below.
		if p.isO5() && aid.Looks(decrypted.Payload) {
			if !p.handleAidCommand(decrypted.Payload, msg.Source, msg.Destination, msg.SequenceNumber) {
				p.state.Save()
				p.takeSnapshot()
				p.mtx.Unlock()
				p.startOver("could not answer the AID command")
				return
			}
			// The phone acknowledges an AID answer as it does any other
			// response (sendO5AidCommand), and that acknowledgement carries
			// a nonce of its own.
			ack, reconnected := p.readResponseAck()
			if ack == nil {
				p.state.Save()
				p.takeSnapshot()
				p.mtx.Unlock()
				log.Infof("pkg pod; no AID answer ACK — re-establishing session")
				if !reconnected {
					p.ble.ShutdownConnection()
				}
				go p.StartAcceptingCommands()
				return
			}
			err := p.consumeAck(ack)
			p.state.Save()
			p.takeSnapshot()
			p.mtx.Unlock()
			if err != nil {
				p.startOver("could not read the AID answer ACK: %s", err)
				return
			}
			p.notifyStateChange()
			continue
		}

		if len(decrypted.Payload) < 16 {
			p.mtx.Unlock()
			p.startOver("decrypted payload too short: %x", decrypted.Payload)
			return
		}
		cmd, err := command.Unmarshal(decrypted.Payload)
		if err != nil {
			p.mtx.Unlock()
			p.startOver("could not unmarshal command: %s", err)
			return
		}
		cmdSeq, requestID, err := cmd.GetHeaderData()
		if err != nil {
			p.mtx.Unlock()
			p.startOver("could not get command header data: %s", err)
			return
		}
		p.state.CmdSeq = cmdSeq

		log.Debugf("pkd pod; cmd: %x", decrypted.Payload)
		data = decrypted.Payload
		n = len(data)
		log.Debugf("pkg pod; len = %d", n)
		pMsg.MsgBodyCommand = data[13 : n-5]
		if data[13] == 0x1c {
			pMsg.DeactivateFlag = true
		}
		log.Tracef("pkg pod; command pod message body = %x", pMsg.MsgBodyCommand)

		var rsp response.Response
		if refusal := p.checkO5Signature(cmd, msgType, signature, signingInput); refusal != nil {
			// The command is not carried out: a real pod answers an
			// unsigned insulin or cancel command with an error and leaves
			// its delivery alone.
			rsp = refusal
		} else {
			p.handleCommand(cmd)

			if cmd.IsResponseHardcoded() {
				rsp, err = cmd.GetResponse()
				if err != nil {
					log.Fatalf("pkg pod; could not get command response: %s", err)
				}
				// The phone checks the product id against the pod type the
				// user chose, and decodes the lot number for the UI.
				switch r := rsp.(type) {
				case *response.VersionResponse:
					r.Product = p.product()
				case *response.SetUniqueID:
					r.Product = p.product()
				}
			} else {
				rsp = p.getResponse(cmd)
			}
		}

		if _, refused := rsp.(*response.ErrorResponse); !refused && cmd.GetType() == command.SET_UNIQUE_ID {
			// Set the unique ID
			log.Tracef("SET_UNIQUE_ID cmd.GetPayload() %x", cmd.GetPayload())
			uniqueId := cmd.GetPayload()
			log.Tracef("SET_UNIQUE_ID uniqueId %x", uniqueId)
			p.ble.RefreshAdvertisingWithSpecifiedId(uniqueId)
			p.state.Id = uniqueId
		}

		switch c := cmd.(type) {
		case *command.StopDelivery:
			// Need to clear BolusEnd *after* response is generated, as it is used
			// to calculate remaining
			if c.StopBolus {
				p.state.BolusEnd = time.Time{}
			}
		}

		p.state.MsgSeq++
		p.state.CmdSeq++
		p.state.Save()
		responseMetadata := &response.ResponseMetadata{
			Dst:       msg.Source,
			Src:       msg.Destination,
			CmdSeq:    p.state.CmdSeq,
			MsgSeq:    p.state.MsgSeq,
			RequestID: requestID,
			AckSeq:    msg.SequenceNumber + 1,
		}
		msg, err = response.Marshal(rsp, responseMetadata)
		if err != nil {
			log.Fatalf("pkg pod; could not marshal command response: %s", err)
		}
		msg, err = encrypt.EncryptMessage(p.state.CK, p.state.NoncePrefix, p.state.NonceSeq, msg)
		if err != nil {
			log.Fatalf("pkg pod; could not encrypt response: %s", err)
		}
		p.state.NonceSeq++
		p.state.Save()

		log.Tracef("pkg pod; sending response: %s", spew.Sdump(msg))
		p.ble.WriteMessage(msg)

		log.Debugf("pkg pod; reading response ACK. Nonce seq %d", p.state.NonceSeq)
		msg, didReconnect = p.readResponseAck()
		if msg == nil {
			// The phone never acknowledged; it will ask again on its next session.
			p.state.Save()
			p.takeSnapshot()
			p.mtx.Unlock()
			log.Infof("pkg pod; no response ACK — re-establishing session")
			if !didReconnect {
				p.ble.ShutdownConnection()
			}
			go p.StartAcceptingCommands()
			return
		}
		// TODO check for SEQ numbers here and the Ack flag
		err = p.consumeAck(msg)
		p.state.Save()
		p.takeSnapshot()
		p.mtx.Unlock()
		if err != nil {
			p.startOver("could not read the response ACK: %s", err)
			return
		}

		log.Debugf("notifyingStateChange")
		p.notifyStateChange()
		if hangUpAfter {
			log.Infof("pkg pod; hanging up after answering message seq %d (hangUpOnNextMessages)", lastMsgSeq)
			p.ble.HangUp()
			go p.StartAcceptingCommands()
			return
		}
	}
}

// readResponseAck waits for the phone to acknowledge a response the pod
// has just sent. A nil message means the phone never answered, and the
// second value says whether it came back on a new connection.
func (p *Pod) readResponseAck() (*message.Message, bool) {
	msg, _, didReconnect := p.ble.ReadMessageWithTimeout(3 * time.Minute)
	return msg, didReconnect
}

// consumeAck decrypts an acknowledgement and advances the nonce it used.
// An acknowledgement carries no payload; anything else means the pod and
// the phone no longer agree on where they are.
func (p *Pod) consumeAck(msg *message.Message) error {
	decrypted, err := encrypt.DecryptMessage(p.state.CK, p.state.NoncePrefix, p.state.NonceSeq, msg)
	if err != nil {
		return fmt.Errorf("could not decrypt the acknowledgement: %s", err)
	}
	p.state.NonceSeq++
	if len(decrypted.Payload) != 0 {
		return fmt.Errorf("expected an empty acknowledgement, got %x", decrypted.Payload)
	}
	return nil
}

// encryptAndSend encrypts a message under the session key and writes it
// to the phone, advancing the nonce the way an answer does.
func (p *Pod) encryptAndSend(msg *message.Message) error {
	out, err := encrypt.EncryptMessage(p.state.CK, p.state.NoncePrefix, p.state.NonceSeq, msg)
	if err != nil {
		return err
	}
	p.state.NonceSeq++
	p.ble.WriteMessage(out)
	return nil
}

func (p *Pod) makeGeneralStatusResponse() response.Response {
	log.Debugf("pkg pod; General status response LastProgSeqNum = %d", p.state.LastProgSeqNum)

	var now = time.Now()

	return &response.GeneralStatusResponse{
		LastProgSeqNum:      p.state.LastProgSeqNum,
		Reservoir:           p.state.Reservoir,
		Alerts:              p.state.ActiveAlertSlots,
		BolusActive:         p.state.BolusEnd.After(now),
		TempBasalActive:     p.state.TempBasalEnd.After(now),
		BasalActive:         p.state.BasalActive,
		ExtendedBolusActive: p.state.ExtendedBolusActive,
		PodProgress:         p.state.PodProgress,
		Delivered:           p.state.Delivered,
		BolusRemaining:      p.state.BolusRemaining(),
		MinutesActive:       p.state.MinutesActive(),
	}
}

func (p *Pod) makeDetailedStatusResponse() response.Response {

	var now = time.Now()
	delivered, bolusRemaining := p.state.ReportedDelivery()

	return &response.DetailedStatusResponse{
		LastProgSeqNum:      p.state.LastProgSeqNum,
		Reservoir:           p.state.Reservoir,
		Alerts:              p.state.ActiveAlertSlots,
		BolusActive:         p.state.BolusEnd.After(now),
		TempBasalActive:     p.state.TempBasalEnd.After(now),
		BasalActive:         p.state.BasalActive,
		ExtendedBolusActive: p.state.ExtendedBolusActive,
		PodProgress:         p.state.PodProgress,
		Delivered:           delivered,
		BolusRemaining:      bolusRemaining,
		MinutesActive:       p.state.ReportedMinutesActive(),
		FaultEvent:          p.state.FaultEvent,
		FaultEventTime:      p.state.FaultTime,
	}
}

func (p *Pod) makeType1StatusResponse() response.Response {

	return &response.Type1StatusResponse{
		TriggeredAlerts: p.state.TriggerTimes,
	}
}

func (p *Pod) makeType3StatusResponse() response.Response {

	return &response.Type3StatusResponse{
		FaultEvent:     p.state.FaultEvent,
		FaultEventTime: p.state.FaultTime,
		MinutesActive:  p.state.ReportedMinutesActive(),
	}
}

func (p *Pod) makeType5StatusResponse() response.Response {

	var activationTime = p.state.ActivationTime

	return &response.Type5StatusResponse{
		FaultEvent:     p.state.FaultEvent,
		FaultEventTime: p.state.FaultTime,
		Year:           uint8(activationTime.Year() - 2000),
		Month:          uint8(activationTime.Month()),
		Day:            uint8(activationTime.Day()),
		Hour:           uint8(activationTime.Hour()),
		Minute:         uint8(activationTime.Minute()),
	}
}

func (p *Pod) getResponse(cmd command.Command) response.Response {
	var rsp response.Response

	getStatus, isStatusRequest := cmd.(*command.GetStatus)
	if p.state.MinutesActive() >= 80*60 && p.state.FaultEvent == 0 {
		// 0x1C = exceeded maximum pod life of 80 hours. SetFault stops any
		// bolus, and the fault happened at 80 hours even if the pod isn't
		// asked until later.
		p.state.SetFault(0x1C)
		p.state.FaultTime = 80 * 60
	}
	if !isStatusRequest || getStatus.RequestType == 0 || getStatus.RequestType == 7 {
		// Not a get status command or a type 0 or type 7 get status
		if p.state.FaultEvent == 0 {
			// Pod is not faulted, return a general status response for the type 0 or 7 get status
			rsp = p.makeGeneralStatusResponse()
		} else {
			// Pod is faulted, return a detailed status response
			rsp = p.makeDetailedStatusResponse()
		}
	} else {
		// Return the requested status type independent of the pod fault state
		switch getStatus.RequestType {
		case 1:
			rsp = p.makeType1StatusResponse()
		case 2:
			rsp = p.makeDetailedStatusResponse()
		case 3:
			rsp = p.makeType3StatusResponse()
		case 5:
			rsp = p.makeType5StatusResponse()
		default:
			// Includes 0x46, 0x50, 0x51 and the nack responses that are all hardcoded
			log.Fatalf("pkg pod; getStatus: unexpected type 0x%x", getStatus.RequestType)
		}
	}

	return rsp
}

// clear the alert bit mask and the trigger times array for alerts in the mask
func (p *Pod) clearAlerts(alertMask uint8) {
	p.state.ActiveAlertSlots = p.state.ActiveAlertSlots &^ alertMask

	for i := 0; i < 8; i++ {
		if ((1 << i) & alertMask) != 0 {
			p.state.TriggerTimes[i] = 0
		}
	}
}

func (p *Pod) handleCommand(cmd command.Command) {

	// this progress advancement happens in the pump control logic in a real pod
	if p.state.PodProgress == response.PodProgressPriming {
		// if enough time has passed for priming to finish, advance PodProgress
		if p.state.BolusEnd.Before(time.Now()) {
			log.Infof("*** Advancing progress to PodProgressPrimingCompleted as prime bolus has ended")
			p.state.PodProgress = response.PodProgressPrimingCompleted
		}
	}
	if p.state.PodProgress == response.PodProgressInsertingCannula {
		// if enough time has passed for cannula insert bolus to finish, advance PodProgress
		if p.state.BolusEnd.Before(time.Now()) {
			log.Infof("*** Advancing progress to PodProgressRunningAbove50U as cannula insert bolus has ended")
			p.state.PodProgress = response.PodProgressRunningAbove50U
		}
	}

	if p.state.PodProgress == response.PodProgressRunningAbove50U {
		// transition PodProgress when reservoir is below 50 / 0.05 = 1000 pulses
		if p.state.Reservoir <= 1000 {
			log.Infof("*** Advancing progress to PodProgressRunningBelow50U based on reservoir value")
			p.state.PodProgress = response.PodProgressRunningBelow50U
		}
	}

	if crashBeforeProcessingCommand && cmd.DoesMutatePodState() {
		log.Fatalf("pkg pod; Crashing before processing command with sequence %d", cmd.GetSeq())
	}

	switch c := cmd.(type) {
	case *command.GetVersion: // 0x03
		p.state.PodProgress = response.PodProgressReminderInitialized

	case *command.SetUniqueID: // 0x07
		p.state.PodProgress = response.PodProgressPairingCompleted

	case *command.GetStatus: // 0x0E
		break

	case *command.SilenceAlerts: // 0x11
		// clears the ActiveAlertSlots bits and Trigger Times for the specified alerts
		p.clearAlerts(c.AlertMask)

	case *command.ProgramAlerts: // 0x19
		// For now just clears the ActiveAlertSlots bits and Trigger Times for alerts being programmed
		// Later could add code to manage timers for configured alerts to make the sim more pod-like.
		p.clearAlerts(c.AlertMask)

	case *command.ProgramInsulin: // 0x1A
		log.Debugf("pkg pod; ProgramInsulin: PodProgress = %d", p.state.PodProgress)

		if c.TableNum == 2 && p.state.BolusEnd.After(time.Now()) {
			// A bolus while one is running faults the pod with 0x31. The pod
			// takes neither the new bolus nor its sequence number.
			log.Infof("pkg pod; bolus of %d pulses while a bolus is running: fault 0x31", c.Pulses)
			p.state.SetFault(0x31)
			return
		}

		if p.state.PodProgress < response.PodProgressPriming {
			// this must be the prime command
			p.state.PodProgress = response.PodProgressPriming
		} else if p.state.PodProgress < response.PodProgressBasalInitialized {
			// this must be the program scheduled basal command
			p.state.PodProgress = response.PodProgressBasalInitialized
		} else if p.state.PodProgress < response.PodProgressInsertingCannula {
			// this must be the insert cannula command
			p.state.PodProgress = response.PodProgressInsertingCannula
		}

		// Programming basal schedule
		if c.TableNum == 0 {
			p.state.BasalActive = true
		}

		// Programming temp basal
		if c.TableNum == 1 {
			p.state.TempBasalEnd = time.Now().Add(time.Duration(c.Duration) * time.Hour / 2)
		}

		// Programming bolus; just immediately decrement reservoir
		// Would be nice to eventually simulate actual pulses over time.
		if c.TableNum == 2 {
			p.state.Delivered += c.Pulses
			p.state.Reservoir -= c.Pulses
			if p.state.PodProgress >= response.PodProgressRunningAbove50U {
				p.state.BolusEnd = time.Now().Add(time.Duration(c.Pulses) * time.Second * 2)
			} else {
				p.state.BolusEnd = time.Now().Add(time.Duration(c.Pulses) * time.Second) // one sec/pulse during pod setup
			}
		}

	case *command.StopDelivery: // 0x1F
		if c.StopBolus {
			p.state.ExtendedBolusActive = false
		}
		if c.StopTempBasal {
			p.state.TempBasalEnd = time.Time{}
		}
		if c.StopBasal {
			p.state.BasalActive = false
		}

	case *command.Deactivate: // 0x1C
		p.state.Deactivate()

	default: // includes 0x08, 0x1E
		// No action
	}

	if cmd.DoesMutatePodState() {
		seq := cmd.GetSeq()
		log.Debugf("pkg pod; Updating LastProgSeqNum = %d", seq)
		p.state.LastProgSeqNum = seq
		if crashAfterProcessingCommand {
			p.state.Save()
			log.Fatalf("pkg pod; Crashing after processing command with sequence %d", seq)
		}
	}
}

func (p *Pod) SetReservoir(newVal float32) {
	p.mtx.Lock()
	p.state.Reservoir = uint16(newVal * 20)
	p.state.Save()
	p.takeSnapshot()
	p.mtx.Unlock()
}

func (p *Pod) SetAlerts(newVal uint8) {
	p.mtx.Lock()
	p.state.ActiveAlertSlots = newVal

	// Save the current pod time in alert trigger
	// time array for any alerts slots going active
	var podTime = p.state.MinutesActive()
	for i := 0; i < 8; i++ {
		if ((1 << i) & newVal) != 0 {
			p.state.TriggerTimes[i] = podTime
		}
	}
	p.state.Save()
	p.takeSnapshot()
	p.mtx.Unlock()
}

func (p *Pod) SetFault(newVal uint8) {
	p.mtx.Lock()
	p.state.SetFault(newVal)
	p.state.Save()
	p.takeSnapshot()
	p.mtx.Unlock()
}

func (p *Pod) SetActiveTime(newVal int) {
	p.mtx.Lock()
	p.state.ActivationTime = time.Now().Add(-time.Duration(newVal) * time.Minute)
	p.state.Save()
	p.takeSnapshot()
	p.mtx.Unlock()
}

// IgnoreNextMessages makes the pod stay connected but not answer the next
// count messages, as a pod that didn't hear them would.
func (p *Pod) IgnoreNextMessages(count int) {
	p.mtx.Lock()
	ignoreMessages = count
	p.mtx.Unlock()
}

// HangUpOnNextMessages makes the pod hang up on each of the next count
// messages: without answering, as a pod that drops the link during a
// command does, or once the phone has acknowledged the answer, as a pod
// that hangs up soon after a command does.
func (p *Pod) HangUpOnNextMessages(count int, afterAnswering bool) {
	p.mtx.Lock()
	hangUpMessages = count
	hangUpAfterAnswering = afterAnswering
	p.mtx.Unlock()
}

// FailNextConnects makes the next count connects fail at service
// discovery, with the pod hanging up after hangUpAfter.
func (p *Pod) FailNextConnects(count int, hangUpAfter time.Duration) error {
	return p.ble.FailNextConnects(count, hangUpAfter)
}

// exitSimulator ends the process; a test replaces it.
var exitSimulator = func(code int) { log.Exit(code) }

// NewPod retires this pod, as when a new one is taken out of its box. Its
// state file is set aside under a dated name and the simulator exits, as it
// does after a deactivation. Started again with -fresh, it is a new pod, not
// yet paired, with its own Bluetooth address. The app is not told: it keeps
// the old pod until the pod is discarded there.
func (p *Pod) NewPod() (string, error) {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	current := p.state.Filename
	retired := current + ".retired-" + time.Now().Format("20060102-150405")
	if err := os.Rename(current, retired); err != nil {
		if !os.IsNotExist(err) {
			return "", err
		}
		retired = "" // never saved, so a new pod already
	}
	// Nothing is saved from here to the exit, so the old pod does not come
	// back if the simulator is started again without -fresh.
	p.state.retired = true
	log.Infof("pkg pod; new pod asked for: this pod's state is set aside as %q. Start with -fresh for the new pod", retired)
	go func() {
		time.Sleep(500 * time.Millisecond) // let the control panel have its answer
		exitSimulator(0)
	}()
	return retired, nil
}

func (p *Pod) CrashNextCommand(beforeProcessing bool) {
	p.mtx.Lock()
	if beforeProcessing {
		crashBeforeProcessingCommand = true
	} else {
		crashAfterProcessingCommand = true
	}
	p.state.Save()
	p.takeSnapshot()
	p.mtx.Unlock()
}
