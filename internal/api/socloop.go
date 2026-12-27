package api

import (
	"context"

	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bestbow35/rackward/internal/alert"
	"github.com/Bestbow35/rackward/internal/collector/proxmox"
	"github.com/Bestbow35/rackward/internal/lab"
	"github.com/Bestbow35/rackward/internal/store"
)

const socPath = "/var/lib/rackward/soc-history.json"

var socSensorLock sync.Mutex

func (s *server) socSensor(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("sensor")
	if s.auth.cfg.Demo || s.auth.cfg.Mode != AuthPassword || (name != "ids" && name != "index" && name != "pve") {
		w.WriteHeader(404)
		return
	}
	key, e := os.ReadFile("/etc/rackward/soc-" + name + ".key")
	if e != nil {
		w.WriteHeader(404)
		return
	}
	packet, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if e != nil {
		w.WriteHeader(400)
		return
	}
	sample, e := socDecode(key, packet, name, socNow())
	if e != nil {
		w.WriteHeader(403)
		return
	}
	socSensorLock.Lock()
	defer socSensorLock.Unlock()
	path := socSensorFile(name)
	var old socSample
	if socRead(path, &old) && old.At >= sample.At {
		w.WriteHeader(409)
		return
	}
	if socSave(path, sample) != nil {
		w.WriteHeader(500)
		return
	}
	w.WriteHeader(204)
}

func socDetails(ctx context.Context, d Data, out map[string]any) {
	var m socMemory
	socRead(socPath, &m)
	m.init()
	forecast := map[string]float64{}
	for k, p := range m.Series {
		if strings.HasPrefix(k, "disk/") && len(p) > 0 && socNow()-p[len(p)-1].At < 2100 {
			if days := socDays(p); days >= 0 {
				forecast[k] = days
			}
		}
	}
	for _, key := range []string{"ids", "index", "pve"} {
		var sample socSample
		if socRead(socSensorFile(key), &sample) {
			sample.Error = socEnglish.Replace(sample.Error)
			out[key] = sample
		}
	}
	events, _ := d.Events(ctx, store.EventQuery{Limit: 40, Kinds: []string{"device_new", "device_back", "guest_started", "guest_stopped", "device_down", "device_up", "device_gone"}})
	for _, ev := range events {
		m.Feed = append(m.Feed, socEntry{ev.TS.Unix(), ev.Summary})
	}
	sort.SliceStable(m.Feed, func(i, j int) bool { return m.Feed[i].At > m.Feed[j].At })
	out["network"] = lab.Read()
	out["drift"] = m.Drift
	opt := lab.Settings()
	out["policy"] = opt.Expected
	out["ignore"] = opt.IgnoreAgents
	out["snapshotDays"] = opt.SnapshotDays
	out["idleMinutes"] = opt.IdleMinutes
	out["probe"] = opt.Probe
	activity, _ := strconv.ParseInt(m.States["packet-change"], 10, 64)
	out["lastTraffic"] = activity
	out["series"] = m.Series
	out["feed"] = m.Feed
	out["days"] = forecast
	out["channels"] = m.Channels
	out["waiting"] = len(m.Pending)
	out["last"] = m.Last
}
func RunSOC(ctx context.Context, d Data, l *alert.Loop) error {
	var m socMemory
	socRead(socPath, &m)
	m.init()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		now := socNow()
		m.Channels = nil
		active := map[string]bool{}
		for _, t := range l.TargetList(ctx) {
			if (t.Service == "ntfy" || t.Service == "discord" || t.Service == "telegram") && t.Name == "soc-"+t.Service {
				m.Channels = append(m.Channels, t.Name)
				active[t.Name] = true
			}
		}
		for k, p := range m.Series {
			if len(p) == 0 || p[len(p)-1].At < now-7*86400 {
				delete(m.Series, k)
			}
		}
		guests := proxmox.SOCGuests()
		names := map[string]string{}
		for _, g := range guests {
			if now-g.At.Unix() > 900 {
				continue
			}
			id := g.Cluster + "/" + socNum(g.VMID)
			names[g.Node+"/"+socNum(g.VMID)] = g.Name
			m.state(now, "vm/"+id, g.Status, g.Name, false)
			if g.Uptime > 0 && g.Status == "running" {
				boot := g.At.Unix() - g.Uptime
				k := "boot/" + id
				prev, _ := strconv.ParseInt(m.States[k], 10, 64)
				if prev > 0 && boot > prev+60 {
					m.log(now, g.Name+" restarted")
				}
				m.States[k] = strconv.FormatInt(boot, 10)
			}
			if g.Status != "running" {
				continue
			}
			if g.CPU != nil {
				m.sample("cpu/"+id, g.At.Unix(), 100*(*g.CPU))
			}
			if g.MaxMem != nil && *g.MaxMem > 0 && g.Mem != nil {
				m.sample("ram/"+id, g.At.Unix(), 100*float64(*g.Mem)/float64(*g.MaxMem))
			}
		}
		db, cancel := context.WithTimeout(ctx, 10*time.Second)
		st, err := d.LoadState(db)
		cancel()
		if err == nil && st != nil {
			if m.Known == nil {
				m.Known = map[string]int64{}
			}
			baseline := m.States["mac-ready"] != ""
			byDevice := map[string][]string{}
			for _, iface := range st.Interfaces {
				if iface.MAC != "" {
					byDevice[iface.DeviceID] = append(byDevice[iface.DeviceID], iface.MAC)
				}
			}
			for _, d := range st.Devices {
				if !d.Present {
					continue
				}
				for _, mac := range append(byDevice[d.ID], d.MACs...) {
					if mac == "" {
						continue
					}
					if baseline && m.Known[mac] == 0 {
						m.log(now, "New MAC · "+d.Name+" · "+mac+" · "+d.MgmtIP)
						m.notice(now, "New network device detected")
					}
					m.Known[mac] = now
				}
			}
			if len(m.Known) > 0 {
				m.States["mac-ready"] = "yes"
			}
			for mac, v := range m.Known {
				if now-v > 90*86400 {
					delete(m.Known, mac)
				}
			}
			m.state(now, "conflicts", condition(len(st.Conflicts) > 0, "IP conflict"), "IPAM", true)
			for _, h := range st.Health {
				if h.Kind != "filesystem" || h.Detail["vmid"] == nil || h.UsedPct == nil || now-h.ReadAt.Unix() > 2100 {
					continue
				}
				key := "disk/" + h.DeviceID + "/" + h.Name
				label := socNum(h.Detail["node"]) + "/" + socNum(h.Detail["vmid"])
				if n := names[label]; n != "" {
					label = n
				}
				m.sample(key, h.ReadAt.Unix(), *h.UsedPct)
				m.state(now, key, socDiskLevel(*h.UsedPct), label+" "+h.Name, true)
			}
		}
		var w struct {
			At     int64
			Error  string
			Agents []struct{ ID, Name, Status string }
		}
		if socRead("/run/rackward-lab/wazuh.json", &w) && now-w.At <= 180 && w.Error == "" {
			m.state(now, "wazuh-api", "OK", "Wazuh API", true)
			for _, a := range w.Agents {
				v := a.Status
				if v == "active" {
					v = "OK"
				} else if v != "disconnected" {
					continue
				}
				m.state(now, "agent/"+a.ID, v, "Wazuh · "+a.Name, true)
			}
		}
		if w.At > 0 && w.Error != "Manager not configured" && (w.Error != "" || now-w.At > 180) {
			m.state(now, "wazuh-api", "offline", "Wazuh API", true)
		}
		var ids socSample
		if socRead(socSensorFile("ids"), &ids) && now-ids.At <= 180 {
			if ids.Running != nil {
				status := "OK"
				if !*ids.Running {
					status = "stopped"
				}
				m.state(now, "ids", status, "Suricata", true)
			}
			if ids.Drops != nil {
				m.sample("drops", ids.At, float64(*ids.Drops))
			}
			if ids.LogBytes != nil {
				m.sample("logs", ids.At, float64(*ids.LogBytes))
			}
		}
		m.operations(ctx, now)
		m.Last = now
		if err := socSave(socPath, &m); err != nil {
			slog.Warn("SOC history unavailable", "err", err)
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
				continue
			}
		}
		queue := m.Pending
		m.Pending = nil
		for _, p := range queue {
			if !active[p.Target] {
				continue
			}
			if p.Due > now {
				m.Pending = append(m.Pending, p)
				continue
			}
			if e := l.SendSOC(ctx, p.Target, p.Text); e != nil {
				p.Attempts++
				p.Due = now + int64(60*p.Attempts)
				if p.Attempts < 4 {
					m.Pending = append(m.Pending, p)
				} else {
					m.log(now, "Delivery failed · "+p.Target)
				}
			}
		}
		if len(queue) > 0 {
			if err := socSave(socPath, &m); err != nil {
				slog.Warn("SOC queue save failed", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
