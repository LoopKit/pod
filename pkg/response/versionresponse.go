package response

import (
	"encoding/binary"
	"encoding/hex"
)

// There are different version response variants retrurned for the 0x7 and 0x3 commands.
// Byte 8 of the shorter 0x15 response for the 0x7 Assign ID command and the
// the byte 15 of the longer 0x1B response for the 0x3 Setup Pod command are
// the product id, which the phone checks against the pod type the user chose
// (OmnipodKit's VersionResponse and BlePodComms.setupPod).
const (
	// The product ids are OmnipodKit's PodType.PodModelType values.
	ProductIDEros     byte = 0x02
	ProductIDDash     byte = 0x04
	ProductIDOmnipod5 byte = 0x05

	// 0x15 version response offsets
	productIDOffset15 = 8
	lotOffset15       = 10
	tidOffset15       = 14
	rssiOffset15      = 18
	addressOffset15   = 19
)

const (
	// An Eros lot number is a 5 digit decimal number printed with a leading "L".
	LotEros uint32 = 33333

	// BLE pod lot numbers whose product code decodes the way the phone expects for
	// each kind of pod: bits 25-30 hold the product, 4 for a DASH U100 and 7
	// for an Omnipod 5 U100 (OmnipodKit's lotDecode).
	LotDash     uint32 = 0x084B9D91 // decodes as PD1U11111111
	LotOmnipod5 uint32 = 0x0E4B9D91 // decodes as PH1U11111111

	// Tid is the pod's sequence number within its lot.
	// This value is returned in the version respones.
	// Use per pod type values based on its product id #.
	TidEros     uint32 = 3333333
	TidDash     uint32 = 4444444
	TidOmnipod5 uint32 = 5555555

	// ErosGainRSSI is the pod's gain/RSSI byte in its 0x15 version response:
	// gain is the top 2 bits & RSSI is the lower 6 bits. OmnipodKit only
	// pairs with an RSSI of between 30 to 59 (ErosPodComms.sendPairMessage).
	ErosGainRSSI byte = 0x2D // gain of 0 and RSSI of 45
)

// Product is which pod the version responses report. The zero value is a
// DASH, which is what the simulator was before it could be anything else.
type Product struct {
	ID  byte
	Lot uint32
	Tid uint32
}


// The 3 products this simulator serves: Eros (Classic), Dash (default), and Omnipod5 (o5)
func ErosProduct() Product {
	return Product{ID: ProductIDEros, Lot: LotEros, Tid: TidEros}
}
func DashProduct() Product {
	return Product{ID: ProductIDDash, Lot: LotDash, Tid: TidDash}
}
func Omnipod5Product() Product {
	return Product{ID: ProductIDOmnipod5, Lot: LotOmnipod5, Tid: TidOmnipod5}
}


func (p Product) getProduct() Product {
	if p.ID == 0 {
		// if not set, default to Dash
		return DashProduct()
	}
	return p
}

type VersionResponse struct {
	Seq     uint16
	Product Product
	Address []byte
}

// This is the VersionResponse sent with the shorter 0x15 response to 0x07 command.

func (r *VersionResponse) Marshal() ([]byte, error) {
	response, _ := hex.DecodeString("01150000000000000002000000000000000000FFFFFFFF")
	product := r.Product.getProduct()

	// Patch in the Product specific ID, Lot & TID values and given pod address
	response[productIDOffset15] = product.ID
	binary.BigEndian.PutUint32(response[lotOffset15:], product.Lot)
	binary.BigEndian.PutUint32(response[tidOffset15:], product.Tid)
	copy(response[addressOffset15:], r.Address)

	// Eros has a Gain/RSSI byte that needs to be properly initialized
	if product.ID == ProductIDEros {
		response[rssiOffset15] = ErosGainRSSI
	}

	// Keep the fixed 0.0.0 values for the firmware and iFirmware for simulated pods.

	return response, nil
}
