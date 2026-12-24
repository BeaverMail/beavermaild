package scaletest

import (
	"testing"
)

// recorder is a testing.TB that notes a failure instead of stopping the test.
type recorder struct {
	testing.TB
	failed bool
}

func (r *recorder) Helper()               {}
func (r *recorder) Fatalf(string, ...any) { r.failed = true }

var sink int

// Linear must tell linear work from quadratic work.
func TestLinear(t *testing.T) {
	// The sums are local: some CPUs run a loop that adds to memory up to 4 times faster now and
	// then, and linear work timed that way looked quadratic.
	linear := func(n int) func() {
		return func() {
			sum := 0
			for i := range 100 * n {
				sum += i
			}
			sink = sum
		}
	}
	quadratic := func(n int) func() {
		return func() {
			sum := 0
			for i := range n {
				for j := range n {
					sum += i ^ j
				}
			}
			sink = sum
		}
	}
	r := &recorder{TB: t}
	if Linear(r, 200000, linear); r.failed {
		t.Error("linear work reported as not linear")
	}
	// A burst of load can slow every round of the small size, and once hid the difference: a few tries.
	for range 3 {
		r = &recorder{TB: t}
		if Linear(r, 4000, quadratic); r.failed {
			return
		}
	}
	t.Error("quadratic work not caught")
}
