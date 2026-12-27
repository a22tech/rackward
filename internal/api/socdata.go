package api

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

type Incident struct {
	Time, Src, Dst, Category, Signature string
	Severity                            int
}
type Volume struct {
	Name           string
	Data, Metadata float64
}
type SnapshotAge struct {
	Guest, Name string
	Created     int64
}
type socSample struct {
	Incidents                                  []Incident
	LastEvent                                  int64
	Logs                                       map[string]int64
	Vulns                                      map[string]map[string]int64
	Volumes                                    []Volume
	Snapshots                                  []SnapshotAge
	At                                         int64
	Running                                    *bool
	Drops, Packets, LogBytes, Alerts, Findings *int64
	Levels                                     map[string]int64
	Error                                      string
}
type socEntry struct {
	At   int64
	Text string
}
type socPush struct {
	Target, Text string
	Attempts     int
	Due          int64
}
type socPoint struct {
	At    int64
	Value float64
}
type socMemory struct {
	Config map[string]map[string]string
	Drift  []socEntry
	Known  map[string]int64

	Series   map[string][]socPoint
	Feed     []socEntry
	States   map[string]string
	Pending  []socPush
	Channels []string
	Last     int64
}

// Normalize lab.4 messages from existing sensors and persisted queues.
var socEnglish = strings.NewReplacer(
	"Kör sudo rackward-metrics setup på Wazuh", "Run sudo rackward-metrics setup on Wazuh",
	"Ingen aktuell kernel_drops i stats.log", "No recent kernel_drops sample in stats.log",
	"Fynd: ", "Findings: ", "Larm: ", "Alerts: ",
	"Leverans misslyckades · ", "Delivery failed · ",
	" · återställd", " · recovered", " · stoppad", " · stopped",
	"kritisk ≥90 %", "critical ≥90%", "varning ≥80 %", "warning ≥80%",
)

func (m *socMemory) init() {
	for i := range m.Feed {
		m.Feed[i].Text = socEnglish.Replace(m.Feed[i].Text)
	}
	for i := range m.Pending {
		m.Pending[i].Text = socEnglish.Replace(m.Pending[i].Text)
	}
	for k, v := range m.States {
		if v == "stoppad" {
			v = "stopped"
		}
		m.States[k] = socEnglish.Replace(v)
	}

	if m.Series == nil {
		m.Series = map[string][]socPoint{}
	}
	if m.States == nil {
		m.States = map[string]string{}
	}
}
func (m *socMemory) log(now int64, msg string) {
	m.Feed = append([]socEntry{{now, msg}}, m.Feed...)
	if len(m.Feed) > 100 {
		m.Feed = m.Feed[:100]
	}
}
func (m *socMemory) state(now int64, k, value, label string, notify bool) {
	old, known := m.States[k]
	if known && old == value {
		return
	}
	m.States[k] = value
	if !known && (value == "OK" || !notify) {
		return
	}
	msg := label + " · " + value
	if value == "OK" {
		msg = label + " · recovered"
	}
	m.log(now, msg)
	if !notify {
		return
	}
	for _, target := range m.Channels {
		if len(m.Pending) < 240 {
			m.Pending = append(m.Pending, socPush{target, msg, 0, now})
		}
	}
}
func (m *socMemory) sample(k string, t int64, v float64) {
	p := m.Series[k]
	if n := len(p); n > 0 && t-p[n-1].At < 240 {
		return
	}
	p = append(p, socPoint{t, v})
	for len(p) > 0 && (len(p) > 2100 || p[0].At < t-7*86400) {
		p = p[1:]
	}
	m.Series[k] = p
}
func socDiskLevel(v float64) string {
	if v >= 90 {
		return "critical ≥90%"
	}
	if v >= 80 {
		return "warning ≥80%"
	}
	return "OK"
}

// Least-squares slope on at most seven days. Suppress projections across
// gaps and when the data is too short, flat or shrinking.
func socDays(p []socPoint) float64 {
	n := len(p)
	if n < 12 || p[n-1].At-p[0].At < 86400 {
		return -1
	}
	var sx, sy, sxx, sxy float64
	for i, v := range p {
		if i > 0 && v.At-p[i-1].At > 7200 {
			return -1
		}
		x := float64(v.At-p[0].At) / 86400
		sx += x
		sy += v.Value
		sxx += x * x
		sxy += x * v.Value
	}
	slope := (float64(n)*sxy - sx*sy) / (float64(n)*sxx - sx*sx)
	if slope <= 0.01 || p[n-1].Value <= p[0].Value {
		return -1
	}
	return math.Max(0, (100-p[n-1].Value)/slope)
}

func socDecode(key, packet []byte, name string, now int64) (socSample, error) {
	var s socSample
	if len(key) != 32 {
		return s, errors.New("key")
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return s, e
	}
	a, e := cipher.NewGCMWithRandomNonce(b)
	if e != nil {
		return s, e
	}
	if len(packet) < a.Overhead() {
		return s, errors.New("short")
	}
	raw, e := a.Open(nil, nil, packet, []byte(name))
	if e != nil {
		return s, e
	}
	if json.Unmarshal(raw, &s) != nil || s.At < now-120 || s.At > now+30 {
		return s, errors.New("sample")
	}
	return s, nil
}
func socSave(path string, v any) error {
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	tmp, e := os.CreateTemp("/var/lib/rackward", "soc-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(data)
	err := tmp.Close()
	if e != nil {
		return e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
func socNum(n any) string { return fmt.Sprint(n) }
func socNow() int64       { return time.Now().Unix() }

func socSensorFile(key string) string { return "/var/lib/rackward/soc-" + key + ".json" }
func socRead(path string, v any) bool {
	b, e := os.ReadFile(path)
	return e == nil && json.Unmarshal(b, v) == nil
}
