//go:build race

package vpprender

// raceEnabled: the race detector slows the compiler roughly 5–10×, so timing budgets scale.
const raceEnabled = true
