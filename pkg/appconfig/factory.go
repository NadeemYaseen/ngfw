package appconfig

// Factory returns the configuration an appliance runs before the setup wizard: a hostname, UTC,
// one admin account whose password lives in the secret store under "admin-password" (set at
// first boot or by the installer), no network interfaces and no policy (the policy model
// requires at least one zone; the setup wizard creates the first zones). It validates cleanly
// so a fresh store always has a committed version 1.
func Factory() *Config {
	return &Config{
		SchemaVersion: SchemaVersion,
		Metadata:      Metadata{Author: "system", Source: "system", Message: "factory default"},
		System: System{
			Hostname: "gencore",
			Timezone: "UTC",
			NTP:      NTP{Servers: []string{"pool.ntp.org"}},
			AdminUsers: []AdminUser{{
				Name: "admin", Role: RoleAdmin, PasswordHash: "secret://admin-password",
			}},
			API: API{HTTPSPort: 443},
		},
		HA:        HA{Mode: "standalone"},
		Telemetry: Telemetry{Retention: Retention{FlowsDays: 30, AlertsDays: 90, CapturesDays: 7}},
	}
}
