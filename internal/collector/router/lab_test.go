package router

import (
	"github.com/Bestbow35/rackward/internal/lab"
	"testing"
)

func TestLabZones(t *testing.T) {
	labRouter("test", "router", []byte(`{"eth0":{"statistics":{"rx_bytes":100,"tx_bytes":200}}}`), []byte(`{"interface":[{"interface":"wan","device":"eth0"}]}`), []byte(`{"values":{"z":{"name":"one",".type":"zone"},"b":{"name":"two",".type":"zone"},"a":{".type":"rule","src":"one","dest":"two","target":"ACCEPT","dest_ip":["192.0.2.1"]}}}`))
	for _, n := range lab.Read() {
		if n.Name == "test" && lab.Policy(n)["one>two"] == "limited" && len(n.Ports) == 1 && n.Ports[0].Rx == 100 {
			return
		}
	}
	t.Fatal("missing rule or counters")
}
