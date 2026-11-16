// Package textdiff renders line-based unified diffs (Myers O(ND)); shared by the appliance
// config store and Gencore Central.
package textdiff

import (
	"fmt"
	"strings"
)

// unifiedDiff renders a unified diff (3 lines of context) between a and b using Myers' O(ND)
// algorithm. Configuration documents are small and their diffs smaller still, so no linear-space
// refinement is needed.
// Unified renders a unified diff (3 lines of context) between a and b.
func Unified(labelA, labelB, a, b string) string {
	al := splitLines(a)
	bl := splitLines(b)
	ops := myers(al, bl)
	changed := false
	for _, op := range ops {
		if op.kind != ' ' {
			changed = true
			break
		}
	}
	if !changed {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", labelA, labelB)

	const ctx = 3
	// Build hunks: an op is a change when kind != ' '.
	i := 0
	for i < len(ops) {
		if ops[i].kind == ' ' {
			i++
			continue
		}
		start := i - ctx
		if start < 0 {
			start = 0
		}
		end := i
		for end < len(ops) {
			if ops[end].kind != ' ' {
				end++
				continue
			}
			// run of context; stop if it is longer than 2*ctx (next change is a new hunk)
			j := end
			for j < len(ops) && ops[j].kind == ' ' {
				j++
			}
			if j == len(ops) || j-end > 2*ctx {
				end += min(ctx, j-end)
				break
			}
			end = j
		}
		if end > len(ops) {
			end = len(ops)
		}
		aStart, aCount, bStart, bCount := ops[start].ai+1, 0, ops[start].bi+1, 0
		for _, op := range ops[start:end] {
			if op.kind != '+' {
				aCount++
			}
			if op.kind != '-' {
				bCount++
			}
		}
		fmt.Fprintf(&sb, "@@ -%s +%s @@\n", rangeStr(aStart, aCount), rangeStr(bStart, bCount))
		for _, op := range ops[start:end] {
			sb.WriteByte(op.kind)
			sb.WriteString(op.text)
			sb.WriteByte('\n')
		}
		i = end
	}
	return sb.String()
}

func rangeStr(start, count int) string {
	if count == 1 {
		return fmt.Sprint(start)
	}
	if count == 0 && start > 0 {
		start--
	}
	return fmt.Sprintf("%d,%d", start, count)
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

type diffOp struct {
	kind   byte // ' ', '-', '+'
	text   string
	ai, bi int // indices in a and b before this op
}

// myers returns the edit script turning a into b.
func myers(a, b []string) []diffOp {
	n, m := len(a), len(b)
	max := n + m
	if max == 0 {
		return nil
	}
	// v[k+max] = furthest x on diagonal k after d steps; keep a copy per d for backtracking.
	v := make([]int, 2*max+2)
	var trace [][]int
	found := false
	for d := 0; d <= max && !found; d++ {
		snapshot := make([]int, len(v))
		copy(snapshot, v)
		trace = append(trace, snapshot)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[k-1+max] < v[k+1+max]) {
				x = v[k+1+max]
			} else {
				x = v[k-1+max] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[k+max] = x
			if x >= n && y >= m {
				found = true
				break
			}
		}
	}
	// Backtrack.
	var ops []diffOp
	x, y := n, m
	for d := len(trace) - 1; d >= 0; d-- {
		vv := trace[d]
		k := x - y
		var prevK int
		if k == -d || (k != d && vv[k-1+max] < vv[k+1+max]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := vv[prevK+max]
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			x--
			y--
			ops = append(ops, diffOp{' ', a[x], x, y})
		}
		if d > 0 {
			if x == prevX {
				y--
				ops = append(ops, diffOp{'+', b[y], x, y})
			} else {
				x--
				ops = append(ops, diffOp{'-', a[x], x, y})
			}
		}
	}
	// reverse
	for i, j := 0, len(ops)-1; i < j; i, j = i+1, j-1 {
		ops[i], ops[j] = ops[j], ops[i]
	}
	return ops
}
