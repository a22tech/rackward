package api

import (
	"crypto/aes"
	"crypto/cipher"
	"math"
	"testing"
)

func TestSOCTrendAndThreshold(t *testing.T) {
	m := socMemory{Channels: []string{"soc-ntfy", "soc-discord", "soc-telegram"}}
	m.init()
	for i := 0; i <= 24; i++ {
		m.sample("disk", int64(i*3600), float64(52+i))
	}
	if math.Abs(socDays(m.Series["disk"])-1) > 1e-6 || socDays(m.Series["disk"][:5]) != -1 {
		t.Fatal("forecast")
	}
	for _, v := range []float64{79, 80, 81, 90, 90, 70} {
		m.state(1, "disk", socDiskLevel(v), "VM", true)
	}
	if len(m.Pending) != 9 || len(m.Feed) != 3 {
		t.Fatal(m.Pending)
	}
}
func TestSOCSensor(t *testing.T) {
	k := make([]byte, 32)
	b, _ := aes.NewCipher(k)
	a, _ := cipher.NewGCMWithRandomNonce(b)
	packet := a.Seal(nil, nil, []byte(`{"At":900,"Drops":1}`), []byte("ids"))
	if _, e := socDecode(k, packet, "ids", 901); e != nil {
		t.Fatal(e)
	}
	if _, e := socDecode(k, packet, "ids", 1200); e == nil {
		t.Fatal("stale")
	}
	if _, e := socDecode(k, packet, "index", 901); e == nil {
		t.Fatal("wrong sensor")
	}
}
