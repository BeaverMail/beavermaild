// Package scaletest checks in tests that work grows linearly with its input, whatever the speed of
// the machine: a bound in seconds fails on a slow or busy runner and passes quadratic code on a fast one.
package scaletest

import (
	"math"
	"runtime"
	"testing"
	"time"
)

// minTime is the shortest measurement worth taking; shorter ones are mostly noise.
const minTime = 20 * time.Millisecond

// Linear fails t unless the work prepare(n) returns grows linearly with n. It times sizes n and 4n
// and fails when the larger takes over 8 times the smaller: linear work takes about 4 times,
// quadratic 16. First n doubles, at most 3 times, until the smaller run takes minTime; work still
// shorter is repeated. More doubling gave fast work inputs larger than the CPU cache, where linear
// work slows down by half and looked quadratic. prepare builds the input outside the timing; the
// work it returns may check its result.
func Linear(t testing.TB, n int, prepare func(n int) func()) {
	t.Helper()
	LinearUpTo(t, n, math.MaxInt/8, prepare)
}

// LinearUpTo is Linear with the larger size never past max: where the code caps its input (a
// header truncated at its limit), a larger size would time the cap, not the work.
func LinearUpTo(t testing.TB, n, max int, prepare func(n int) func()) {
	t.Helper()
	smallRun := prepare(n)
	took := timed(smallRun, 1)
	for i := 0; took < minTime && i < 3 && 8*n <= max; i++ {
		n *= 2
		smallRun = prepare(n)
		took = timed(smallRun, 1)
	}
	times := 1 + int(minTime/(took+1))
	largeRun := prepare(4 * n)
	var small, large time.Duration
	// Load can favour one size for a whole measurement: only three bad ones in a row fail.
	for range 3 {
		if small, large = measure(smallRun, largeRun, times); large <= 8*small {
			return
		}
	}
	t.Fatalf("%d runs of size %d took %v, of size %d %v: %.1f times for 4 times the input, want about 4 (linear)",
		times, n, small, 4*n, large, float64(large)/float64(small))
}

// measure alternates the sizes and keeps the fastest run of each: a burst of load from other tests
// slows some rounds of both, not all rounds of one.
func measure(smallRun, largeRun func(), times int) (small, large time.Duration) {
	small, large = math.MaxInt64, math.MaxInt64
	for range rounds {
		small = min(small, timed(smallRun, times))
		large = min(large, timed(largeRun, times))
	}
	return small, large
}

const rounds = 5

func timed(run func(), times int) time.Duration {
	runtime.GC()
	start := time.Now()
	for range times {
		run()
	}
	return time.Since(start)
}
