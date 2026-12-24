// Package plugintest holds the tests of the Gencore VPP plugins (gdpi, gfw, gsteer, gshape)
// at the plugin level (QA-02, ADR-0096): their binary API driven directly, with hostile
// arguments, and their nodes fed crafted packets by VPP's packet generator. They run against a
// disposable VPP with the packaged plugins (tools/vpp-dev), as the live renderer tests do; the
// package has no non-test code but these helpers.
package plugintest

import (
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/codec"
)

// Raw sends a message of a known type with a body written by hand: counts and lengths that
// disagree with the bytes that follow, which the generated encoder never produces.
type Raw struct {
	api.Message
	Body []byte
}

var _ codec.Marshaler = (*Raw)(nil)

// Size implements codec.Marshaler.
func (r *Raw) Size() int { return len(r.Body) }

// Marshal implements codec.Marshaler.
func (r *Raw) Marshal(b []byte) ([]byte, error) {
	if b == nil {
		b = make([]byte, len(r.Body))
	}
	copy(b, r.Body)
	return b, nil
}
