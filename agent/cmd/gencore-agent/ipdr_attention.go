package main

import (
	"fmt"

	"github.com/gencore/ngfw/agent/internal/retention"
	"github.com/gencore/ngfw/pkg/ipdr"
)

// retentionAttention warns when the records will not last as long as required.
func retentionAttention(st retention.Status, required int) []ipdr.Attention {
	var out []ipdr.Attention
	if st.DaysToFull > 0 {
		level := "warning"
		if st.DaysToFull <= 14 {
			level = "critical"
		}
		out = append(out, ipdr.Attention{Level: level, Text: fmt.Sprintf("At today's rate the disk is full in %d days, before the records reach their retention. Add disk or keep other records for less time (System, Retention).", st.DaysToFull)})
	}
	for _, d := range st.Datasets {
		name := map[string]string{"nat": "NAT log", "sessions": "sessions", "logins": "login history"}[d.ID]
		if name == "" || d.EffectiveDays == 0 {
			continue
		}
		switch {
		case required > 0 && d.EffectiveDays < required:
			out = append(out, ipdr.Attention{Level: "critical", Text: fmt.Sprintf("The %s is kept %d days, but %d are required.", name, d.EffectiveDays, required)})
		case required == 0 && d.ID == "nat" && d.EffectiveDays < 365:
			out = append(out, ipdr.Attention{Level: "info", Text: fmt.Sprintf("The NAT log is kept %d days. If the law asks for longer, set the IPDR retention (System, Retention).", d.EffectiveDays)})
		}
	}
	return out
}
