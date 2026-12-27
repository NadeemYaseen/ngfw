package main

import "testing"

func TestShort(t *testing.T) {
	for in, want := range map[string]string{
		"Samsung Electronics Co.,Ltd":     "Samsung",
		"HUAWEI TECHNOLOGIES CO.,LTD":     "HUAWEI",
		"Apple, Inc.":                     "Apple",
		"Intel Corporate":                 "Intel",
		"Raspberry Pi Trading Ltd":        "Raspberry Pi Trading",
		"Seiko Epson Corporation":         "Seiko Epson",
		"  Cisco   Systems, Inc":          "Cisco Systems",
		"Inc":                             "Inc",
		"Hon Hai Precision Ind. Co.,Ltd.": "Hon Hai Precision Ind",
	} {
		if got := Short(in); got != want {
			t.Errorf("Short(%q) = %q, want %q", in, got, want)
		}
	}
}
