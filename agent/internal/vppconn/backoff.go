package vppconn

import (
	"math"
	"time"
)

// Backoff computes an exponential delay for the given zero-based attempt, doubling from min up to
// max, with ±20% jitter taken from rnd (a value in [0,1)). It never returns less than min/2 or more
// than max*1.2, so callers can rely on bounded retry intervals.
func Backoff(attempt int, min, max time.Duration, rnd float64) time.Duration {
	if min <= 0 {
		min = time.Second
	}
	if max < min {
		max = min
	}
	if attempt < 0 {
		attempt = 0
	}
	// Guard against overflow for large attempts.
	exp := math.Min(float64(attempt), 30)
	d := float64(min) * math.Pow(2, exp)
	if d > float64(max) {
		d = float64(max)
	}
	jitter := 1 + (rnd*0.4 - 0.2) // [0.8, 1.2)
	d *= jitter
	return time.Duration(d)
}
