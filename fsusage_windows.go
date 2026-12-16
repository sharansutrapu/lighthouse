//go:build windows

package main

import (
	"os"

	"github.com/shirou/gopsutil/v3/disk"
)

// rootFilesystemUsage returns the total and used bytes of the system drive.
// LightHouse targets Linux hosts; this exists so the project builds and can be
// exercised on a Windows development machine.
func rootFilesystemUsage() (total, used int64, err error) {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	u, err := disk.Usage(drive + `\`)
	if err != nil {
		return 0, 0, err
	}
	return int64(u.Total), int64(u.Used), nil
}
