package correlate

import (
	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
	"testing"
)

func TestManualAPClients(t *testing.T) {
	sw := snap("sw", "swos").dev(model.Device{Key: "s", Name: "core", Kind: model.KindSwitch, MACs: []string{mac(1)}}).port("s", "P7", "").fdb("s", "P7", mac(43), "34:ab:cd:ef:12:34", "00:00:5e:00:01:01")
	sw.s.FDB[0].VLAN = 20
	ctl := snap("ctl", "unifi").dev(model.Device{Key: "c", Name: "phone", Kind: model.KindClient, Observed: true}).port("c", "", mac(43)).
		dev(model.Device{Key: "a", Name: "AP34AB-CDEF-1234", Kind: model.KindClient, Observed: true}).port("a", "", "34:ab:cd:ef:12:34").
		dev(model.Device{Key: "w", Name: "controller", Kind: model.KindClient, Observed: true}).port("w", "", "00:00:5e:00:01:01")
	snaps := []*collector.Snapshot{sw.s, ctl.s}
	man := manualSet([]model.Device{{ID: "dev_ap", Kind: model.KindAP, Name: "Air"}}, nil, model.Link{A: model.Endpoint{DeviceID: "dev_sw", Interface: "P7"}, B: model.Endpoint{DeviceID: "dev_ap"}, Source: model.LinkManual})
	man.CorrelateIDs["dev_sw"] = Correlate(snaps).Device("sw/s").ID
	r := CorrelateWith(snaps, man)
	wantLinks(t, r, "core:P7-Air:? manual 100", "Air:?-phone:? fdb 50")
	for _, l := range r.Links {
		if l.Source == model.LinkFDB && l.Evidence[0] != "Likely Wi-Fi · VLAN 20" {
			t.Fatal(l)
		}
	}
}
