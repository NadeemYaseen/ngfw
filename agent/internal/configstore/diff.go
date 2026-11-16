package configstore

import "github.com/gencore/ngfw/pkg/textdiff"

// unifiedDiff renders a unified diff (3 lines of context); see pkg/textdiff.
func unifiedDiff(labelA, labelB, a, b string) string { return textdiff.Unified(labelA, labelB, a, b) }
