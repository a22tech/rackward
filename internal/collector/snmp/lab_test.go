package snmp

import "testing"

func TestLabTelemetry(t *testing.T) {
	w := Walk{ifName + ".7": {Type: 'x', Bytes: []byte("Gi1/0/7")}, ifOperStatus + ".7": {Type: 'i', Int: 1}}
	k := ".2.0.0.0.0.1"
	x := Walk{labPoE + ".1.7": {Type: 'u', Uint: 15000}, labStation + "7" + k: {Type: 'x', Bytes: []byte("test")}, labStation + "25" + k: {Type: 'i', Int: 10}, labStats + "1" + k: {Type: 'i', Int: -52}}
	n := labSwitch("test", "switch", w, x)
	if len(n.Ports) != 1 || n.Ports[0].Watts == nil || *n.Ports[0].Watts != 15 || !n.Ports[0].Up || len(n.Clients) != 1 || n.Clients[0].Band != "5 GHz" || n.Clients[0].RSSI != -52 {
		t.Fatal(n)
	}
}
