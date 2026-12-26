package router

import (
	"bytes"
	"testing"
)

func TestOpenWrtSourceList(t *testing.T) {
	raw := load(t, "openwrt/synthetic-24.10")
	const key = "uci-firewall.json"
	raw[key] = bytes.Replace(raw[key], []byte(`"values": {`), []byte(`"values": {"acl":{".type":"rule","src_ip":["192.0.2.1"]},`), 1)
	raw[key] = bytes.Replace(raw[key], []byte(`"src_ip": "10.0.0.0/24"`), []byte(`"src_ip": ["192.0.2.0/24","198.51.100.0/24"]`), 1)
	snap, err := ParseOpenWrt("gw", raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range snap.Routers[0].Forwards {
		if f.Name == "web range" && f.FromNet == "192.0.2.0/24 198.51.100.0/24" {
			return
		}
	}
	t.Fatalf("missing source restrictions: %+v", snap.Routers[0].Forwards)
}
