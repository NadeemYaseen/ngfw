//go:build linux

package sysinfo

import "golang.org/x/sys/unix"

// DisableTHP turns transparent huge pages off for the agent process (and the helpers it starts).
// With THP "always" (Debian's default), khugepaged folds the heap pages the Go runtime has
// returned to the kernel back into huge pages, so the agent's RSS creeps up while its heap does
// not: 40 MB a day in the PERF-05 soak, with 260 MB of the RSS in huge pages. VPP and the rest of
// the system are not affected.
func DisableTHP() error {
	return unix.Prctl(unix.PR_SET_THP_DISABLE, 1, 0, 0, 0)
}
