package retention

import (
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// The IPDR floor lengthens what IPDR answers from, and never shortens anything.
func TestIPDRFloor(t *testing.T) {
	var nat, flows Dataset
	for _, d := range Datasets {
		switch d.ID {
		case "nat":
			nat = d
		case "flows":
			flows = d
		}
	}
	r := appconfig.Retention{IPDRDays: 365}
	for _, c := range []struct{ cur, want int }{{180, 365}, {365, 0}, {730, 0}, {0, 365}} {
		if got := nat.want(r, c.cur); got != c.want {
			t.Errorf("nat kept %d days: want() = %d, want %d", c.cur, got, c.want)
		}
	}
	if flows.want(r, 30) != 0 {
		t.Error("the floor must not touch the flows")
	}
	if nat.want(appconfig.Retention{NATDays: 400, IPDRDays: 365}, 180) != 400 || nat.want(appconfig.Retention{NATDays: 90}, 180) != 90 {
		t.Error("a configured value")
	}
}

func TestForecast(t *testing.T) {
	st := Status{DiskFree: 1000, DiskTotal: 5000, Datasets: []DatasetStatus{
		{EffectiveDays: 30, Bytes: 300, BytesPerDay: 10},  // full period held: grows no more
		{EffectiveDays: 365, Bytes: 100, BytesPerDay: 10}, // 355 days to go
		{EffectiveDays: 20, Bytes: 100, BytesPerDay: 10},  // 10 days to go
	}}
	st.forecast()
	if st.Growth != 3650 || st.DaysToFull != 90 { // 10 days at 20, then 80 at 10
		t.Errorf("%+v", st)
	}
	st.DiskFree, st.Growth, st.DaysToFull = 4000, 0, 0
	if st.forecast(); st.DaysToFull != 0 {
		t.Errorf("it fits: %+v", st)
	}
}
