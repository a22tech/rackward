package lab

import "testing"

func TestCounters(t *testing.T) {
	if Rate(1, 2, 60) != nil || Rate(1, 0, 0) != nil || Rate(1, 0, 3600) != nil || *Rate(125001, 1, 1) != 1 {
		t.Fatal("counter or reset")
	}
}
func TestPolicy(t *testing.T) {
	n := Network{Zones: []string{"a", "b", "c"}, Rules: []Rule{{From: "a", To: "b", Limited: true}, {From: "b", To: "*"}}}
	p := Policy(n)
	if p["a>b"] != "limited" || p["b>a"] != "open" || p["c>a"] != "none" {
		t.Fatal(p)
	}
	if len(Changes(p, p)) != 0 || len(Changes(p, map[string]string{})) != 6 {
		t.Fatal("drift")
	}
}
