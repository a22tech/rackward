package proxmox

import (
	"encoding/json"
	"sort"
	"sync"
	"time"
)

// Sample only the public numeric fields from the existing inventory call.
type SOCGuest struct {
	Uptime                            int64
	VMID                              int
	Name, Node, Type, Status, Cluster string
	CPU                               *float64
	Mem, MaxMem                       *int64
	At                                time.Time
}

var socCache sync.Map

func sampleSOC(cluster string, raw []byte, at time.Time) {
	var r struct {
		Data []struct {
			SOCGuest
			Template int
		}
	}
	if json.Unmarshal(raw, &r) != nil {
		return
	}
	rows := []SOCGuest{}
	for _, v := range r.Data {
		if v.Template != 0 || (v.Type != "lxc" && v.Type != "qemu") || v.VMID <= 0 {
			continue
		}
		g := v.SOCGuest
		g.Cluster = cluster
		g.At = at
		if g.Status != "running" {
			g.CPU = nil
			g.Mem = nil
		}
		rows = append(rows, g)
	}
	socCache.Store(cluster, rows)
}
func SOCGuests() []SOCGuest {
	rows := []SOCGuest{}
	socCache.Range(func(_, value any) bool {
		for _, g := range value.([]SOCGuest) {
			if time.Since(g.At) < time.Hour {
				rows = append(rows, g)
			}
		}
		return true
	})
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Cluster != rows[j].Cluster {
			return rows[i].Cluster < rows[j].Cluster
		}
		return rows[i].VMID < rows[j].VMID
	})
	return rows
}
