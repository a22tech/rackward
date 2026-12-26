package router

import (
	"bytes"
	"testing"
)

func TestOpenWrtFirewallLists(t *testing.T) {
	raw := load(t, "openwrt/synthetic-24.10")
	const key = "uci-firewall.json"
	raw[key] = bytes.Replace(raw[key], []byte(`"values": {`), []byte(`"values": {"acl":{".type":"rule","src_ip":["192.0.2.1"],"dest_ip":["192.0.2.2","192.0.2.3"],"dest_port":["80","443"]},`), 1)
	raw[key] = bytes.Replace(raw[key], []byte(`"src_ip": "10.0.0.0/24"`), []byte(`"src_ip": ["192.0.2.0/24","198.51.100.0/24"]`), 1)
	raw[key] = bytes.Replace(raw[key], []byte(`"dest_ip": "10.0.50.40", "dest_port": "8000-8010"`), []byte(`"dest_ip":["10.0.50.40"],"dest_port":["8000-8010"]`), 1)
	raw[key] = bytes.Replace(raw[key], []byte(`"src_dport": "8000-8010"`), []byte(`"src_dport":["8000-8010"],"src_dip":["192.0.2.9"]`), 1)
	snap, err := ParseOpenWrt("gw", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Routers[0].Forwards) != 3 {
		t.Fatalf("expected 3 redirects, got %+v", snap.Routers[0].Forwards)
	}
	for _, f := range snap.Routers[0].Forwards {
		if f.Name == "web range" && f.IntIP == "10.0.50.40" && f.ExtIP == "192.0.2.9" && f.ExtPort == "8000-8010" && f.IntPort == "8000-8010" && f.FromNet == "192.0.2.0/24 198.51.100.0/24" {
			return
		}
	}
	t.Fatalf("missing source restrictions: %+v", snap.Routers[0].Forwards)
}
