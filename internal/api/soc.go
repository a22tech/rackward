package api

import (
	"encoding/json"
	"github.com/Bestbow35/rackward/internal/collector/proxmox"
	"github.com/Bestbow35/rackward/internal/lab"
	"net/http"
	"os"
)

const labSignal = "/var/lib/rackward/.lab-request"

func (s *server) soc(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.auth.cfg.Mode != AuthPassword || s.auth.cfg.Demo || s.auth.user(r) == "" {
		writeError(w, 403, "Password session required")
		return
	}
	_, err := os.Stat("/run/rackward-lab/enabled")
	if r.Method == "POST" {
		if err != nil || r.Header.Get("X-Lab-Action") != "update" || r.Header.Get("Origin") == "" || r.Header.Get("Origin") != "https://"+r.Host && r.Header.Get("Origin") != "http://"+r.Host {
			writeError(w, 403, "Update unavailable")
			return
		}
		f, e := os.OpenFile(labSignal, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			writeError(w, 409, "Update already requested or unavailable")
			return
		}
		f.Close()
		writeJSON(w, 202, map[string]bool{"queued": true})
		return
	}
	if r.URL.Path == "/api/soc/network" {
		writeJSON(w, 200, lab.Read())
		return
	}
	answer := map[string]any{"version": s.build.Version, "guests": proxmox.SOCGuests(), "enabled": err == nil}
	for _, key := range []string{"wazuh", "update"} {
		if buf, e := os.ReadFile("/run/rackward-lab/" + key + ".json"); e == nil && json.Valid(buf) {
			answer[key] = json.RawMessage(buf)
		}
	}
	if r.URL.Path != "/api/soc/status" {
		socDetails(r.Context(), s.data, answer)
	} else {
		delete(answer, "guests")
		delete(answer, "wazuh")
	}
	writeJSON(w, 200, answer)
}
