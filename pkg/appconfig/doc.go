// Package appconfig defines the complete appliance configuration document (AGT-02):
// system settings, network (interfaces, VLANs, bonds, bridges, VRFs, routes, routing
// protocols, DHCP, DNS), the security policy (pkg/policy), VPN, security services, HA
// and telemetry. It is the single document that the standalone UI, the local API and
// Gencore Central produce, and that the agent's config store versions and renderers
// consume.
//
// The package is deliberately free of engine specifics: nothing here knows about VPP,
// FRR or Suricata. Renderers translate a validated *Config into engine state.
//
// Validate performs schema-independent semantic checks (cross references, overlaps,
// consistency) and returns every problem found with a JSON Pointer to the offending
// field so user interfaces can attach them to form controls. Structural validation is
// covered by the generated JSON Schema (see Schema / GenerateSchema).
//
// Sections whose engines arrive in later tasks (VPN, IDS profiles, HA) are modelled
// minimally here so the document shape is stable; their fields grow with those tasks.
package appconfig
