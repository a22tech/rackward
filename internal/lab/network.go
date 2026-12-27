// Package lab shares bounded, read-only telemetry between collectors and the operations page.
package lab

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type Port struct {
	Name, Label string
	Up          bool
	Speed       int64
	Rx, Tx      uint64
	Measured    bool
	In, Out     *float64
	Watts       *float64
}
type Client struct {
	MAC, IP, SSID, AP, Band string
	RSSI, VLAN              int64
	Since                   int64
	Rx, Tx                  uint64
	In, Out                 *float64
	Measured                bool
}
type Network struct {
	Name, Host     string
	At             int64
	Ports          []Port
	Clients        []Client
	Capacity, Used *float64
	Config         map[string]string
	Zones          []string
	Rules          []Rule
	Warning        string
}
type Rule struct {
	From, To, Name, Scope string
	Limited               bool
}
type Options struct {
	Probe        string
	Expected     map[string]string
	IgnoreAgents []string
	SnapshotDays int
	IdleMinutes  int
}

func Settings() Options {
	var o Options
	if b, e := os.ReadFile("/etc/rackward/lab.json"); e == nil {
		if json.Unmarshal(b, &o) != nil {
			o = Options{}
		}
	}
	if o.SnapshotDays <= 0 {
		o.SnapshotDays = 7
	}
	if o.IdleMinutes < 3 {
		o.IdleMinutes = 10
	}
	return o
}

var mu sync.Mutex
var history = map[string]Network{}

func Rate(n, prev uint64, elapsed int64) *float64 {
	if elapsed <= 0 || elapsed > 1200 || n < prev {
		return nil
	}
	v := 8 * float64(n-prev) / float64(elapsed) / 1e6
	return &v
}
func Publish(n Network) {
	mu.Lock()
	defer mu.Unlock()
	n.At = time.Now().Unix()
	k := n.Name + "@" + n.Host
	before := history[k]
	dt := n.At - before.At
	if dt < 5 {
		return
	}
	for key, h := range history {
		if n.At-h.At > 3600 {
			delete(history, key)
		}
	}
	pm := map[string]Port{}
	for _, p := range before.Ports {
		pm[p.Name] = p
	}
	for i, p := range n.Ports {
		if old, ok := pm[p.Name]; ok && p.Measured && old.Measured {
			n.Ports[i].In = Rate(p.Rx, old.Rx, dt)
			n.Ports[i].Out = Rate(p.Tx, old.Tx, dt)
		}
	}
	cm := map[string]Client{}
	for _, c := range before.Clients {
		cm[c.MAC] = c
	}
	for i, c := range n.Clients {
		n.Clients[i].Since = n.At
		if old, ok := cm[c.MAC]; ok && old.AP == c.AP && old.SSID == c.SSID && dt < 1200 {
			n.Clients[i].Since = old.Since
			if old.Measured && c.Measured {
				n.Clients[i].In = Rate(c.Rx, old.Rx, dt)
				n.Clients[i].Out = Rate(c.Tx, old.Tx, dt)
			}
		}
	}
	sort.Slice(n.Ports, func(i, j int) bool { return n.Ports[i].Name < n.Ports[j].Name })
	sort.Slice(n.Clients, func(i, j int) bool { return n.Clients[i].MAC < n.Clients[j].MAC })
	history[k] = n
}
func Read() []Network {
	mu.Lock()
	defer mu.Unlock()
	out := []Network{}
	for _, h := range history {
		if time.Now().Unix()-h.At < 3600 {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
func Policy(n Network) map[string]string {
	result := map[string]string{}
	for _, a := range n.Zones {
		for _, b := range n.Zones {
			if a == b {
				continue
			}
			key := a + ">" + b
			state := "none"
			for _, r := range n.Rules {
				if (r.From == a || r.From == "*") && (r.To == b || r.To == "*") {
					if !r.Limited {
						state = "open"
						break
					}
					state = "limited"
				}
			}
			result[key] = state
		}
	}
	return result
}
func Changes(a, b map[string]string) []string {
	var out []string
	for k, v := range a {
		if b[k] != v {
			out = append(out, k+" · "+v+" → "+b[k])
		}
	}
	for k, v := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k+" · added "+v)
		}
	}
	sort.Strings(out)
	return out
}
func List(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, p := range x {
			if z, ok := p.(string); ok {
				parts = append(parts, z)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}
