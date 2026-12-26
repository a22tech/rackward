package snmp

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
)

func TestCiscoContextIDs(t *testing.T) {
	ids, err := contextIDs("v3", "10, 20,10")
	if err != nil || !slices.Equal(ids, []int{10, 20}) {
		t.Fatal(ids, err)
	}
	for _, bad := range []string{"0", "4095", "10,", "vlan-10", "-1"} {
		if _, err := contextIDs("v3", bad); err == nil {
			t.Fatal(bad)
		}
	}
	if _, err := contextIDs("v2c", "10"); err == nil {
		t.Fatal("accepted v2c")
	}
	if ids, err := contextIDs("v2c", ""); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
}

func TestCiscoContextWalk(t *testing.T) {
	raw := collector.Raw{}
	const mac = ".2.0.0.0.0.42"
	warnings := fetchVLANs(context.Background(), raw, []int{10, 20, 30}, func(name, root string, w Walk) error {
		if name == "vlan-20" {
			return errors.New("access denied")
		}
		switch root {
		case dot1dTpFdbPort:
			w[root+mac] = Value{Type: 'i', Int: 3}
			w[root+".2.0.0.0.0.43"] = Value{Type: 'i', Int: 4}
		case dot1dTpFdbStatus:
			w[root+".2.0.0.0.0.43"] = Value{Type: 'i', Int: 4}
		case dot1dBasePortIfIndex:
			if name == "vlan-30" {
				w[root+".3"] = Value{Type: 'i', Int: 7}
			}
		default:
			t.Fatal(root)
		}
		return nil
	})
	if len(warnings) != 1 || len(raw) != 2 {
		t.Fatal(warnings, raw)
	}
	rows := map[int]*ifRow{3: {Interface: model.Interface{Name: "port3"}}, 7: {Interface: model.Interface{Name: "port7"}}}
	f := []model.FDBEntry{{MAC: "02:00:00:00:00:01", Port: "port3"}}
	var extra []model.Interface
	for range 2 {
		if err := mergeVLANs(raw, map[int]int{3: 3}, rows, func(i int) int { return i }, &f, &extra); err != nil {
			t.Fatal(err)
		}
	}
	if len(f) != 3 || f[1].VLAN != 10 || f[1].Port != "port3" || f[2].VLAN != 30 || f[2].Port != "port7" || len(extra) > 0 {
		t.Fatalf("%+v", f)
	}
}

func TestEmptyCiscoContext(t *testing.T) {
	warnings := fetchVLANs(context.Background(), collector.Raw{}, []int{10, 20, 30}, func(name, root string, w Walk) error {
		if root == dot1dBasePortIfIndex {
			if name == "vlan-10" {
				w[root+".3"] = Value{Type: 'i', Int: 103}
			}
			if name == "vlan-30" {
				return errors.New("access denied")
			}
		}
		return nil
	})
	if len(warnings) != 2 || warnings[1] != "vlan-30 bridge: access denied" {
		t.Fatal(warnings)
	}
}
func TestCiscoVLANReplay(t *testing.T) {
	base := Walk{
		sysDescr:                        {Type: 's', Bytes: []byte("Cisco IOS Software")},
		ifName + ".103":                 {Type: 's', Bytes: []byte("Gi1/0/3")},
		ifDescr + ".103":                {Type: 's', Bytes: []byte("Gi1/0/3")},
		ifType + ".103":                 {Type: 'i', Int: 6},
		dot1dBasePortIfIndex + ".3":     {Type: 'i', Int: 103},
		dot1dTpFdbPort + ".2.0.0.0.0.1": {Type: 'i', Int: 3},
	}
	raw := collector.Raw{WalkFile: base.Encode()}
	for _, id := range []int{10, 20} {
		raw[vlanFile(id)] = Walk{dot1dTpFdbPort + ".2.0.0.0.0.42": {Type: 'i', Int: 3}}.Encode()
	}
	snap, err := Parse("synthetic", raw)
	if err != nil {
		t.Fatal(err)
	}
	found := map[int]bool{}
	for _, entry := range snap.FDB {
		if entry.Port != "Gi1/0/3" {
			t.Fatal(entry)
		}
		found[entry.VLAN] = true
	}
	if len(snap.FDB) != 3 || !found[0] || !found[10] || !found[20] {
		t.Fatal(snap.FDB)
	}
}
