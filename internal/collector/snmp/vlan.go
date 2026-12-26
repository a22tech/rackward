package snmp

import (
	"context"
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
)

// Only explicitly selected contexts are queried. An empty field preserves the original read.
func contextIDs(version, spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	if !strings.EqualFold(version, "v3") {
		return nil, fmt.Errorf("vlan_contexts requires SNMPv3")
	}
	var ids []int
	seen := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		id, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || id < 1 || id > 4094 {
			return nil, fmt.Errorf("invalid VLAN ID %q (expected 1-4094)", part)
		}
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
		if len(ids) > 64 {
			return nil, fmt.Errorf("limit vlan_contexts to 64 VLANs")
		}
	}
	return ids, nil
}

func vlanFile(id int) string { return fmt.Sprintf("vlan-%d.txt", id) }
func vlanID(file string) int {
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(file, "vlan-"), ".txt"))
	if err != nil || n < 1 || n > 4094 || file != vlanFile(n) {
		return 0
	}
	return n
}

// IsWalkFile tells the fixture scrubber to scrub contextual MAC indices too.
func IsWalkFile(file string) bool { return file == WalkFile || vlanID(file) != 0 }

// Keep per-context OIDs separate: the same MAC can be learned in multiple VLANs.
func fetchVLANs(ctx context.Context, raw collector.Raw, ids []int, walk func(string, string, Walk) error) []string {
	var warnings []string
	for _, id := range ids {
		name := fmt.Sprintf("vlan-%d", id)
		w := Walk{}
		for _, root := range []string{dot1dTpFdbPort, dot1dTpFdbStatus, dot1dBasePortIfIndex} {
			if ctx.Err() != nil {
				return append(warnings, "VLAN reads interrupted: "+ctx.Err().Error())
			}
			part := Walk{}
			if err := walk(name, root, part); err != nil {
				warnings = append(warnings, fmt.Sprintf("%s %s: %v", name, root, err))
				if root == dot1dTpFdbPort {
					break
				}
				continue
			}
			if root == dot1dTpFdbPort && len(part) == 0 {
				// An empty walk can also mean a denied context. Require a readable bridge map.
				probe := Walk{}
				if err := walk(name, dot1dBasePortIfIndex, probe); err != nil {
					warnings = append(warnings, fmt.Sprintf("%s bridge: %v", name, err))
				} else if len(bridgePorts(probe)) == 0 {
					warnings = append(warnings, name+": empty MAC table, context access unconfirmed")
				}
				break
			}
			maps.Copy(w, part)
		}
		if len(w) > 0 {
			raw[vlanFile(id)] = w.Encode()
		}
	}
	return warnings
}

// Use the per-VLAN bridge mapping when available, falling back to the base mapping.
func mergeVLANs(raw collector.Raw, base map[int]int, rows map[int]*ifRow, at func(int) int, fdb *[]model.FDBEntry, extra *[]model.Interface) error {
	type key struct {
		mac  string
		vlan int
	}
	seen := map[key]bool{}
	known := map[string]bool{}
	for _, e := range *fdb {
		seen[key{e.MAC, e.VLAN}] = true
	}
	for _, i := range *extra {
		known[i.Name] = true
	}
	for _, file := range raw.Files() {
		id := vlanID(file)
		if id == 0 {
			continue
		}
		w, err := ParseWalk(raw[file])
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		bridge := maps.Clone(base)
		for bp, n := range bridgePorts(w) {
			bridge[bp] = at(n)
		}
		entries, virtual := macTable(w, bridge, rows)
		for _, e := range entries {
			k := key{e.MAC, id}
			if seen[k] {
				continue
			}
			seen[k] = true
			e.VLAN = id
			*fdb = append(*fdb, e)
		}
		for _, i := range virtual {
			if !known[i.Name] {
				*extra = append(*extra, i)
				known[i.Name] = true
			}
		}
	}
	return nil
}
