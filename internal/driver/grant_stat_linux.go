//go:build linux

package driver

import "syscall"

func hasStickyBit(st syscall.Stat_t) bool {
	return st.Mode&syscall.S_ISVTX != 0
}
