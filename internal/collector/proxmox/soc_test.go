package proxmox

import (
	"testing"
	"time"
)

func TestSOCReading(t *testing.T) {
	defer socCache.Delete("lab")
	sampleSOC("lab", []byte(`{"data":[{"type":"qemu","vmid":1,"cpu":0.25,"mem":32,"maxmem":64,"status":"running"},{"type":"lxc","vmid":2,"status":"stopped","cpu":0},{"type":"qemu","vmid":3,"template":1}]}`), time.Now())
	var rows []SOCGuest
	for _, g := range SOCGuests() {
		if g.Cluster == "lab" {
			rows = append(rows, g)
		}
	}
	if len(rows) != 2 || *rows[0].CPU != 0.25 || *rows[0].MaxMem != 64 || rows[1].CPU != nil {
		t.Fatal(rows)
	}
}
