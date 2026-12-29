package osslot

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gencore/ngfw/agent/internal/runner"
)

// BundleInfo is what `rauc info` reports of a bundle whose signature it verified.
type BundleInfo struct {
	Compatible, Version string
	// Meta holds the manifest's [meta.<group>] keys as "<group>.<key>", lower case with '_'
	// for '-' (RAUC's shell output), e.g. "gencore.data_encryption".
	Meta map[string]string
}

// DataEncryption is the [meta.gencore] data-encryption value of releases that open an encrypted
// data partition (ADR-0131 §7).
const DataEncryption = "luks2-tpm2"

// ErrCannotOpenData refuses a release that could not open this appliance's encrypted data
// partition: it would boot without its configuration and fall back (ADR-0131 §7).
var ErrCannotOpenData = errors.New("this appliance's data partition is encrypted, and the bundle's release cannot open it (no [meta.gencore] data-encryption=" + DataEncryption + "): install a release from 2026-12 or later")

// InspectBundle runs `rauc info` (which verifies the signature and the compatible string) and
// refuses, on an encrypted appliance, a release that cannot open the data partition.
func InspectBundle(ctx context.Context, exec runner.Runner, cmd, file string, encrypted bool) (BundleInfo, error) {
	if cmd == "" {
		cmd = "rauc"
	}
	out, err := runner.Or(exec).Output(ctx, cmd, "info", "--output-format=shell", file)
	if err != nil {
		return BundleInfo{}, fmt.Errorf("not a GencoreOS update for this appliance: %s", raucError(err))
	}
	info := ParseBundleInfo(out)
	if encrypted && info.Meta["gencore.data_encryption"] != DataEncryption {
		return info, ErrCannotOpenData
	}
	return info, nil
}

// ParseBundleInfo reads `rauc info --output-format=shell`: KEY='value' lines, where a single
// quote inside a value is written as quote, backslash, quote, quote (shell quoting).
func ParseBundleInfo(out []byte) BundleInfo {
	info := BundleInfo{Meta: map[string]string{}}
	for line := range strings.SplitSeq(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.ReplaceAll(v, `'\''`, `'`)
		v = strings.TrimSuffix(strings.TrimPrefix(v, "'"), "'")
		switch {
		case k == "RAUC_MF_COMPATIBLE":
			info.Compatible = v
		case k == "RAUC_MF_VERSION":
			info.Version = v
		case strings.HasPrefix(k, "RAUC_META_"):
			rest := strings.ToLower(strings.TrimPrefix(k, "RAUC_META_"))
			// The group is the first word: RAUC_META_GENCORE_DATA_ENCRYPTION.
			if g, key, ok := strings.Cut(rest, "_"); ok {
				info.Meta[g+"."+key] = v
			}
		}
	}
	return info
}
