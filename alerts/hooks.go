package alerts

// MaintenanceCheck lets maintenance windows silence alerts without this package
// depending on the scheduler. When it is set and returns true for a container
// name (system-level alerts use "System"), the alert is recorded as suppressed
// instead of being delivered (see maintenanceActive and judge in dispatch.go).
// The scheduler feature sets it from an init().
var MaintenanceCheck func(containerName string) bool
