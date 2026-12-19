//go:build !linux

package csidriver

import "os"

func validateStateOwner(os.FileInfo) error { return nil }
