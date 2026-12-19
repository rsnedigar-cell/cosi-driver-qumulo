//go:build linux

package csidriver

import (
	"fmt"
	"os"
	"syscall"
)

func validateStateOwner(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
		return fmt.Errorf("directory must be owned by root or the driver user; correct host ownership")
	}
	return nil
}
