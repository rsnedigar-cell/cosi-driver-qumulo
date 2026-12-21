//go:build !linux

package driver

import (
	"os"
	"syscall"
)

func hasStickyBit(st syscall.Stat_t) bool {
	return os.FileMode(st.Mode)&os.ModeSticky != 0
}
