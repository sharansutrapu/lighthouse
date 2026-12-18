package main

import (
	"time"

	"lighthouse/db"
)

// metricsSamplePoint is the minimal normalized metric point used to compute
// true per-second network and disk I/O rates from consecutive samples.
type metricsSamplePoint struct {
	Timestamp      time.Time
	NetRxBytes     int64
	NetTxBytes     int64
	DiskReadBytes  int64
	DiskWriteBytes int64
}

// metricsRates holds computed per-second rates (bytes/sec) for one sample.
type metricsRates struct {
	NetRxRate     float64
	NetTxRate     float64
	DiskReadRate  float64
	DiskWriteRate float64
}

const (
	metricsDefaultSampleSeconds = 30.0
	metricsMinIntervalSeconds   = 0.5
	metricsMaxIntervalSeconds   = 3600.0
)

// metricsComputeRatesFromPoints computes per-second rates for a slice of samples
// ordered chronologically (oldest first).
//
// In db.Stat and db.SystemStat, NetRxBytes / NetTxBytes / DiskReadBytes /
// DiskWriteBytes store the byte *delta* accumulated since the previous 30s
// sample (with negative/reset deltas clamped to 0 at collection time).
// Dividing each sample's delta by the actual elapsed seconds since the previous
// sample yields true bytes/sec, handling irregular intervals and counter resets.
func metricsComputeRatesFromPoints(points []metricsSamplePoint) []metricsRates {
	out := make([]metricsRates, len(points))
	for i, pt := range points {
		dt := metricsDefaultSampleSeconds
		if i > 0 {
			elapsed := pt.Timestamp.Sub(points[i-1].Timestamp).Seconds()
			if elapsed >= metricsMinIntervalSeconds && elapsed <= metricsMaxIntervalSeconds {
				dt = elapsed
			} else if elapsed > metricsMaxIntervalSeconds {
				// Gap larger than an hour: fall back to the nominal sample interval
				// rather than diluting a single 30s delta across hours.
				dt = metricsDefaultSampleSeconds
			}
		}

		out[i] = metricsRates{
			NetRxRate:     metricsNonNegRate(pt.NetRxBytes, dt),
			NetTxRate:     metricsNonNegRate(pt.NetTxBytes, dt),
			DiskReadRate:  metricsNonNegRate(pt.DiskReadBytes, dt),
			DiskWriteRate: metricsNonNegRate(pt.DiskWriteBytes, dt),
		}
	}
	return out
}

func metricsNonNegRate(delta int64, dt float64) float64 {
	if delta <= 0 || dt <= 0 {
		return 0
	}
	return float64(delta) / dt
}

// metricsComputeCounterRates computes per-second rates from cumulative counters
// (e.g., when comparing raw Docker counter snapshots), handling counter resets
// where curr < prev by clamping that interval's delta to 0.
func metricsComputeCounterRates(prev, curr metricsSamplePoint) metricsRates {
	dt := curr.Timestamp.Sub(prev.Timestamp).Seconds()
	if dt < metricsMinIntervalSeconds {
		dt = metricsDefaultSampleSeconds
	}
	return metricsRates{
		NetRxRate:     metricsCounterDeltaRate(prev.NetRxBytes, curr.NetRxBytes, dt),
		NetTxRate:     metricsCounterDeltaRate(prev.NetTxBytes, curr.NetTxBytes, dt),
		DiskReadRate:  metricsCounterDeltaRate(prev.DiskReadBytes, curr.DiskReadBytes, dt),
		DiskWriteRate: metricsCounterDeltaRate(prev.DiskWriteBytes, curr.DiskWriteBytes, dt),
	}
}

func metricsCounterDeltaRate(prev, curr int64, dt float64) float64 {
	if curr <= prev || dt <= 0 {
		return 0
	}
	return float64(curr-prev) / dt
}

// metricsContainerStatRates computes rates for db.Stat rows ordered DESC (newest
// first, matching handleGETContainersIdHistory) and returns a parallel slice
// indexed in the same DESC order.
func metricsContainerStatRates(statsDesc []db.Stat) []metricsRates {
	n := len(statsDesc)
	if n == 0 {
		return nil
	}
	asc := make([]metricsSamplePoint, n)
	for i := 0; i < n; i++ {
		s := statsDesc[n-1-i]
		asc[i] = metricsSamplePoint{
			Timestamp:      s.Timestamp,
			NetRxBytes:     s.NetRxBytes,
			NetTxBytes:     s.NetTxBytes,
			DiskReadBytes:  s.DiskReadBytes,
			DiskWriteBytes: s.DiskWriteBytes,
		}
	}
	ratesAsc := metricsComputeRatesFromPoints(asc)
	ratesDesc := make([]metricsRates, n)
	for i := 0; i < n; i++ {
		ratesDesc[i] = ratesAsc[n-1-i]
	}
	return ratesDesc
}

// metricsSystemStatRates computes rates for db.SystemStat rows ordered DESC
// (newest first, matching handleGETSystemHistory) and returns a parallel slice
// indexed in the same DESC order.
func metricsSystemStatRates(statsDesc []db.SystemStat) []metricsRates {
	n := len(statsDesc)
	if n == 0 {
		return nil
	}
	asc := make([]metricsSamplePoint, n)
	for i := 0; i < n; i++ {
		s := statsDesc[n-1-i]
		asc[i] = metricsSamplePoint{
			Timestamp:      s.Timestamp,
			NetRxBytes:     s.NetRxBytes,
			NetTxBytes:     s.NetTxBytes,
			DiskReadBytes:  s.DiskReadBytes,
			DiskWriteBytes: s.DiskWriteBytes,
		}
	}
	ratesAsc := metricsComputeRatesFromPoints(asc)
	ratesDesc := make([]metricsRates, n)
	for i := 0; i < n; i++ {
		ratesDesc[i] = ratesAsc[n-1-i]
	}
	return ratesDesc
}
