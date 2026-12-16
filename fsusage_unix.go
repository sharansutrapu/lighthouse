//go:build !windows

package main

import "syscall"

// rootFilesystemUsage returns the total and used bytes of the root filesystem
// via a raw statfs syscall.
func rootFilesystemUsage() (total, used int64, err error) {
	var stat syscall.Statfs_t
	if err = syscall.Statfs("/", &stat); err != nil {
		return 0, 0, err
	}
	total = int64(stat.Blocks) * int64(stat.Bsize)
	free := int64(stat.Bavail) * int64(stat.Bsize)
	return total, total - free, nil
}
