package api

import (
	"context"
	"fmt"
	"github.com/Bestbow35/rackward/internal/lab"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func condition(b bool, s string) string {
	if b {
		return s
	}
	return "OK"
}
func (m *socMemory) notice(now int64, msg string) {
	m.log(now, msg)
	for _, t := range m.Channels {
		if len(m.Pending) < 240 {
			m.Pending = append(m.Pending, socPush{t, msg, 0, now})
		}
	}
}
func (m *socMemory) drift(now int64, s string) {
	m.Drift = append([]socEntry{{now, s}}, m.Drift...)
	if len(m.Drift) > 120 {
		m.Drift = m.Drift[:120]
	}
}
func (m *socMemory) operations(ctx context.Context, now int64) {
	o := lab.Settings()
	if m.Config == nil {
		m.Config = map[string]map[string]string{}
	}
	for _, n := range lab.Read() {
		if now-n.At > 900 {
			continue
		}
		if len(n.Config) > 0 {
			if old := m.Config[n.Name]; old != nil {
				changes := lab.Changes(old, n.Config)
				if len(changes) > 0 {
					m.notice(now, fmt.Sprintf("%s · %d configuration changes", n.Name, len(changes)))
					for _, v := range changes {
						m.drift(now, n.Name+" · "+v)
					}
				}
			}
			m.Config[n.Name] = n.Config
		}
		for pair, actual := range lab.Policy(n) {
			if expected := o.Expected[pair]; expected != "" {
				m.state(now, "policy/"+n.Name+"/"+pair, condition(expected != actual, actual+" (expected "+expected+")"), n.Name+" "+pair, true)
			}
		}
		for _, p := range n.Ports {
			k := n.Name + "/" + p.Name
			if p.In != nil && p.Out != nil && (p.Up || *p.In+*p.Out > 0) {
				m.sample("rx/"+k, n.At, *p.In)
				m.sample("tx/"+k, n.At, *p.Out)
			}
			if strings.HasPrefix(p.Name, "Gi") || strings.HasPrefix(p.Name, "Fa") || strings.HasPrefix(p.Name, "Te") {
				if m.States["port/"+k] == "down" && p.Up {
					m.notice(now, k+" · port activated")
				}
				m.States["port/"+k] = condition(!p.Up, "down")
			}
		}
		for _, c := range n.Clients {
			if c.In != nil && c.Out != nil {
				m.sample("wifi/"+c.MAC, n.At, *c.In+*c.Out)
			}
		}
	}
	for _, name := range []string{"ids", "index", "pve"} {
		var s socSample
		if !socRead(socSensorFile(name), &s) {
			continue
		}
		m.state(now, "stale/"+name, condition(now-s.At > 180, "sensor stale"), name, true)
		if now-s.At > 180 {
			continue
		}
		for file, size := range s.Logs {
			m.sample("log/"+name+"/"+file, s.At, float64(size))
		}
		if name == "ids" {
			m.state(now, "ids-stats", condition(s.Packets == nil, "packet counters unavailable"), "Suricata", true)
			if s.Packets != nil {
				prev, _ := strconv.ParseInt(m.States["packet-at"], 10, 64)
				count, _ := strconv.ParseInt(m.States["packet-count"], 10, 64)
				last, _ := strconv.ParseInt(m.States["packet-change"], 10, 64)
				if prev == 0 || s.At-prev > 180 || *s.Packets < count {
					delete(m.States, "packet-change")
					m.States["packet-base"] = socNum(s.At)
					last = 0
				}
				if last == 0 {
					last, _ = strconv.ParseInt(m.States["packet-base"], 10, 64)
				}
				if prev > 0 && s.At-prev <= 180 && *s.Packets > count {
					last = s.At
					m.States["packet-change"] = socNum(last)
				}
				if s.At > prev && prev > 0 && s.At-prev <= 180 && *s.Packets >= count {
					delta := *s.Packets - count
					m.sample("pps", s.At, float64(delta)/float64(s.At-prev))
					drops, e := strconv.ParseInt(m.States["packet-drops"], 10, 64)
					if e == nil && s.Drops != nil && *s.Drops >= drops && delta > 0 {
						m.sample("drop-rate", s.At, 100*float64(*s.Drops-drops)/float64(delta))
					}
				}
				m.States["packet-count"] = socNum(*s.Packets)
				m.States["packet-at"] = socNum(s.At)
				m.States["packet-drops"] = ""
				if s.Drops != nil {
					m.States["packet-drops"] = socNum(*s.Drops)
				}
				m.state(now, "ids-idle", condition(s.At-last >= int64(o.IdleMinutes)*60, "no packet growth"), "Suricata", true)
			}
		}
		if name == "index" && s.LastEvent > 0 {
			m.state(now, "index-idle", condition(now-s.LastEvent >= int64(o.IdleMinutes)*60, "no recent findings"), "Wazuh", true)
		}
		if name == "pve" {
			for _, v := range s.Volumes {
				for kind, value := range map[string]float64{"data": v.Data, "metadata": v.Metadata} {
					k := "disk/thin/" + v.Name + "/" + kind
					m.sample(k, s.At, value)
					m.state(now, k, socDiskLevel(value), v.Name+" "+kind, true)
				}
			}
			old := 0
			for _, p := range s.Snapshots {
				if now-p.Created > int64(o.SnapshotDays)*86400 {
					old++
				}
			}
			if s.Error == "" {
				m.state(now, "snapshots", condition(old > 0, "old snapshots"), "Proxmox", true)
			}
		}
	}
	if ip := net.ParseIP(o.Probe); ip != nil && !ip.IsUnspecified() && !ip.IsMulticast() {
		c, cancel := context.WithTimeout(ctx, 9*time.Second)
		defer cancel()
		cmd := exec.CommandContext(c, "ping", "-n", "-c", "4", "-W", "1", ip.String())
		cmd.Env = []string{"LC_ALL=C"}
		b, e := cmd.Output()
		if e != nil && !strings.Contains(string(b), "packet loss") {
			m.state(now, "ping", "probe unavailable", "Internet", true)
			return
		}
		hits := regexp.MustCompile("time[=<]([0-9.]+)").FindAllStringSubmatch(string(b), 4)
		m.sample("loss", now, float64(4-len(hits))*25)
		m.state(now, "ping", condition(len(hits) == 0, "no reply"), "Internet probe", true)
		if len(hits) > 0 {
			var sum, jitter, prev float64
			for i, h := range hits {
				v, _ := strconv.ParseFloat(h[1], 64)
				sum += v
				if i > 0 {
					d := v - prev
					if d < 0 {
						d = -d
					}
					jitter += d
				}
				prev = v
			}
			m.sample("latency", now, sum/float64(len(hits)))
			if len(hits) > 1 {
				m.sample("jitter", now, jitter/float64(len(hits)-1))
			}
		}
	}
}
