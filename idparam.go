package main

import "strconv"

// parseUintParam parses a positive decimal identifier taken from a URL
// parameter or form value.
//
// GORM treats a non-numeric string handed to First/Find/Delete as a raw SQL
// condition rather than a primary-key value, so every request-derived ID must
// be parsed before it reaches the database layer.
func parseUintParam(raw string) (uint, bool) {
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint(n), true
}
