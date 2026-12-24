package devclass

import (
	"testing"
)

func TestClassify(t *testing.T) {
	const (
		iphoneUA  = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
		galaxyUA  = "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"
		tabletUA  = "Mozilla/5.0 (Linux; Android 13; Lenovo TB-X606F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
		windowsUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
		macUA     = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
		linuxUA   = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
		tvUA      = "Mozilla/5.0 (Web0S; Linux/SmartTV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0 Safari/537.36 WebAppManager"
	)
	for _, c := range []struct {
		name            string
		e               Evidence
		typ, os, vendor string
		confidence      string
		random          bool
	}{
		{"iPhone browser and name", Evidence{Hostname: "Janes-iPhone", MAC: "8a:1f:00:11:22:33", UserAgents: []string{iphoneUA}},
			Phone, "iOS", "Apple", "high", true},
		{"Samsung phone", Evidence{UserAgents: []string{galaxyUA}}, Phone, "Android", "Samsung", "high", false},
		{"Android tablet", Evidence{UserAgents: []string{tabletUA}}, Tablet, "Android", "", "high", false},
		{"Windows default name only", Evidence{Hostname: "DESKTOP-4F7QK2M.corp.example"}, Computer, "Windows", "", "medium", false},
		{"Windows browser and update agent", Evidence{UserAgents: []string{windowsUA, "Windows-Update-Agent/1022.1108.2012.0 Client-Protocol/2.80"}},
			Computer, "Windows", "", "high", false},
		{"Mac", Evidence{UserAgents: []string{macUA}, Apps: []string{"TLS.AppleiCloud"}}, Computer, "macOS", "Apple", "high", false},
		{"Linux desktop", Evidence{UserAgents: []string{linuxUA}}, Computer, "Linux", "", "high", false},
		{"LG TV", Evidence{UserAgents: []string{tvUA}}, TV, "webOS", "LG", "high", false},
		{"HP printer", Evidence{Hostname: "HP3C2AF4"}, Printer, "", "HP", "medium", false},
		{"Brother printer", Evidence{Hostname: "BRN30055C8A1B2C"}, Printer, "", "Brother", "medium", false},
		{"ESP device", Evidence{Hostname: "ESP_3A1B2C"}, IoT, "", "Espressif", "medium", false},
		{"Xbox app only", Evidence{Apps: []string{"Xbox"}}, GameConsole, "", "Microsoft", "low", false},
		{"Apple background traffic", Evidence{UserAgents: []string{"com.apple.trustd/2.0 CFNetwork/1568 Darwin/24.0.0"}}, "", "", "Apple", "low", false},
		{"nothing known", Evidence{Hostname: "files", MAC: "00:1b:21:12:34:56"}, "", "", "", "", false},
		{"random MAC only", Evidence{MAC: "da:a1:19:00:00:01"}, "", "", "", "", true},
		// QEMU's prefix is locally administered too: flagged, but names nothing.
		{"virtual machine", Evidence{MAC: "52:54:00:12:34:56"}, "", "", "", "", true},
		// A desktop-mode browser on a phone: the phone's name and its other user agents outvote it.
		{"phone name, desktop UA", Evidence{Hostname: "Galaxy-S23", UserAgents: []string{linuxUA, galaxyUA}}, Phone, "Android", "Samsung", "high", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := Classify(c.e)
			if r.Type != c.typ || r.OS != c.os || r.Vendor != c.vendor || r.Confidence != c.confidence || r.RandomMAC != c.random {
				t.Fatalf("got %+v", r)
			}
		})
	}
}
