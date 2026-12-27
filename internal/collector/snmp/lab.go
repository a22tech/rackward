package snmp

import (
	"fmt"
	"github.com/Bestbow35/rackward/internal/lab"
	"github.com/gosnmp/gosnmp"
	"strings"
	"time"
)

const labHC = ".1.3.6.1.2.1.31.1.1.1."
const labPoE = ".1.3.6.1.4.1.9.9.402.1.2.1.9"
const labPS = ".1.3.6.1.2.1.105.1.3.1."
const labStation = ".1.3.6.1.4.1.14179.2.1.4.1."
const labStats = ".1.3.6.1.4.1.14179.2.1.6.1."

// Extra counters stay outside recorded inventory walks.
func (c *Collector) labWalk(g *gosnmp.GoSNMP, w Walk) {
	if g.Version != gosnmp.Version3 {
		return
	}
	x := Walk{}
	roots := []string{labHC + "6", labHC + "10"}
	if strings.Contains(strings.ToLower(w.Text(sysDescr)), "cisco") {
		roots = append(roots, labPoE, labPS+"2", labPS+"4")
	}
	if strings.HasPrefix(strings.ToLower(c.name), "wlc-") {
		roots = []string{labStation + "7", labStation + "4", labStation + "2", labStation + "25", labStation + "29", labStats + "1", labStats + "2", labStats + "3"}
	}
	old, r := g.Timeout, g.Retries
	defer func() { g.Timeout = old; g.Retries = r }()
	g.Timeout = time.Second
	g.Retries = 0
	g.ContextName = ""
	warn := ""
	for _, root := range roots {
		if until, ok := g.Context.Deadline(); ok && time.Until(until) < 2*time.Second {
			warn = "Limited polling time"
			break
		}
		err := g.BulkWalk(walkRoot(root), func(p gosnmp.SnmpPDU) error {
			if len(x) > 8192 {
				return fmt.Errorf("sample limit")
			}
			if v, ok := fromPDU(p); ok {
				x[p.Name] = v
			}
			return nil
		})
		if err != nil {
			warn = "Partial SNMP telemetry"
			break
		}
	}
	n := labSwitch(c.name, c.host, w, x)
	n.Warning = warn
	lab.Publish(n)
}
func labSwitch(name, host string, w, x Walk) lab.Network {
	n := lab.Network{Name: name, Host: host, Config: map[string]string{}}
	num := func(v Value) int64 { z, _ := v.Number(); return z }
	for id, v := range w.Column(ifName) {
		label := v.Text()
		if label == "" {
			continue
		}
		suffix := "." + id
		a, b := x[labHC+"6"+suffix], x[labHC+"10"+suffix]
		p := lab.Port{Name: label, Label: w.Text(ifAlias + suffix), Up: num(w[ifOperStatus+suffix]) == 1, Speed: num(w[ifHighSpeed+suffix]), Rx: a.Uint, Tx: b.Uint, Measured: a.Type == 'u' && b.Type == 'u'}
		var slot, port int
		if _, e := fmt.Sscanf(label, "Gi%d/0/%d", &slot, &port); e == nil {
			if z, ok := x[fmt.Sprintf("%s.%d.%d", labPoE, slot, port)].Number(); ok {
				watts := float64(z) / 1000
				p.Watts = &watts
			}
		}
		n.Config[label] = fmt.Sprintf("admin=%d description=%s", num(w[ifAdminStatus+suffix]), p.Label)
		n.Ports = append(n.Ports, p)
	}
	for _, col := range []string{dot1qVlanStaticEgressPorts, dot1qVlanStaticUntaggedPorts} {
		for id, v := range w.Column(col) {
			n.Config[col+"."+id] = fmt.Sprintf("%x", v.Bytes)
		}
	}
	sum := func(col string) *float64 {
		var val *float64
		for _, v := range x.Column(col) {
			if z, ok := v.Number(); ok {
				if val == nil {
					val = new(float64)
				}
				*val += float64(z)
			}
		}
		return val
	}
	n.Capacity = sum(labPS + "2")
	n.Used = sum(labPS + "4")
	for idx, v := range x.Column(labStation + "7") {
		mac := macFromArcs(arcs(idx))
		if mac == "" {
			continue
		}
		k := "." + idx
		a, b := x[labStats+"2"+k], x[labStats+"3"+k]
		band := map[int64]string{1: "5 GHz", 2: "2.4 GHz", 3: "2.4 GHz", 6: "2.4 GHz", 7: "5 GHz", 10: "5 GHz", 11: "5 GHz", 12: "2.4 GHz"}[num(x[labStation+"25"+k])]
		n.Clients = append(n.Clients, lab.Client{MAC: mac, SSID: v.Text(), AP: macBytes(x[labStation+"4"+k].Bytes), IP: x[labStation+"2"+k].Str, Band: band, VLAN: num(x[labStation+"29"+k]), RSSI: num(x[labStats+"1"+k]), Rx: a.Uint, Tx: b.Uint, Measured: a.Type == 'u' && b.Type == 'u'})
	}
	return n
}
