package ipfixseq

import (
	"testing"
	"time"
)

func TestLoss(t *testing.T) {
	t0 := time.Unix(1000, 0)
	type msg struct {
		seq uint32
		n   int
	}
	for name, tc := range map[string]struct {
		in      []msg
		lost    uint64
		records bool
	}{
		"per message":           {[]msg{{1, 5}, {2, 5}, {3, 5}, {4, 5}, {5, 5}, {8, 5}}, 2, false},
		"per record":            {[]msg{{0, 5}, {5, 5}, {10, 5}, {15, 5}, {20, 5}, {40, 5}}, 15, true},
		"late message":          {[]msg{{1, 5}, {2, 5}, {3, 5}, {4, 5}, {6, 5}, {5, 5}, {7, 5}}, 0, false},
		"undecided, no false":   {[]msg{{0, 5}, {5, 1}, {6, 3}, {7, 3}}, 0, false},
		"restart":               {[]msg{{900000000, 1}, {1, 1}, {2, 1}}, 0, false},
		"wrap":                  {[]msg{{0xffffffff, 1}, {0, 1}, {1, 1}}, 0, false},
		"templates not counted": {[]msg{{1, 5}, {1, 0}, {2, 5}, {3, 5}, {4, 5}, {5, 0}, {5, 5}, {6, 5}}, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			d := New()
			for i, m := range tc.in {
				d.Message("vpp", 3, m.seq, m.n, true, t0.Add(time.Duration(i)*time.Second))
			}
			if got := d.Take(t0.Add(time.Duration(len(tc.in)) * time.Second)); len(got) != 0 {
				t.Errorf("reported at once: %+v", got)
			}
			got := d.Take(t0.Add(time.Minute))
			if tc.lost == 0 && len(got) == 0 {
				return
			}
			if len(got) != 1 || got[0].Lost != tc.lost || got[0].Records != tc.records {
				t.Errorf("%+v", got)
			}
			if len(d.Take(t0.Add(2*time.Minute))) != 0 {
				t.Error("reported twice")
			}
		})
	}
	d := New()
	d.Message("vpp", 1, 1, 1, false, t0)
	d.Message("vpp", 1, 9, 1, false, t0)
	if got := d.Take(t0.Add(time.Minute)); len(got) != 0 {
		t.Errorf("flows without NAT events: %+v", got)
	}
}
