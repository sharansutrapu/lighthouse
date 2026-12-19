package main

import (
	"context"
	"errors"
	"log"
	"sort"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"gorm.io/gorm"
)

const (
	metricsRollupBucket1m = "1m"
	metricsRollupBucket5m = "5m"
	metricsRollupBucket1h = "1h"

	metricsRollup5mRetentionDays = 30
	metricsRollup1hRetentionDays = 400
	metricsRollupWorkerInterval  = 5 * time.Minute
)

// StatRollup stores pre-aggregated 1m, 5m, or 1h metrics for a container or host
// system, enabling fast queries over multi-week and multi-month ranges.
type StatRollup struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	Scope         string    `gorm:"index:idx_metrics_rollup_lookup,priority:1" json:"scope"` // "container" | "system"
	Subject       string    `gorm:"index:idx_metrics_rollup_lookup,priority:2" json:"subject"`
	NodeID        string    `gorm:"index:idx_metrics_rollup_lookup,priority:3" json:"node_id"`
	Bucket        string    `gorm:"index:idx_metrics_rollup_lookup,priority:4" json:"bucket"` // "1m" | "5m" | "1h"
	BucketStart   time.Time `gorm:"index:idx_metrics_rollup_lookup,priority:5" json:"bucket_start"`
	CPUAvg        float64   `json:"cpu_avg"`
	CPUMax        float64   `json:"cpu_max"`
	MemAvg        int64     `json:"mem_avg"`
	MemMax        int64     `json:"mem_max"`
	NetRxRate     float64   `json:"net_rx_rate"`
	NetTxRate     float64   `json:"net_tx_rate"`
	DiskReadRate  float64   `json:"disk_read_rate"`
	DiskWriteRate float64   `json:"disk_write_rate"`
	Samples       int       `json:"samples"`
}

func init() {
	db.RegisterModels(&StatRollup{})
	RegisterFeatureWorker("metrics-rollups", metricsRollupWorkerMain)
}

// metricsChooseResolution picks the optimal storage resolution for a queried
// time span: raw for <= 6h, 5m rollups for <= 7d, and 1h rollups for > 7d.
func metricsChooseResolution(from, to time.Time) string {
	if from.IsZero() || to.IsZero() || !to.After(from) {
		return ""
	}
	span := to.Sub(from)
	switch {
	case span <= 6*time.Hour:
		return ""
	case span <= 7*24*time.Hour:
		return metricsRollupBucket5m
	default:
		return metricsRollupBucket1h
	}
}

func metricsBucketDuration(bucket string) time.Duration {
	switch bucket {
	case metricsRollupBucket1m:
		return time.Minute
	case metricsRollupBucket5m:
		return 5 * time.Minute
	case metricsRollupBucket1h:
		return time.Hour
	default:
		return 5 * time.Minute
	}
}

type metricsRawRow struct {
	Subject        string
	NodeID         string
	Timestamp      time.Time
	CPU            float64
	Memory         int64
	NetRxBytes     int64
	NetTxBytes     int64
	DiskReadBytes  int64
	DiskWriteBytes int64
}

// metricsAggregateRawToRollups groups chronological raw samples into fixed-width
// buckets (1m, 5m, 1h). Empty buckets (gaps) are omitted rather than zero-filled.
func metricsAggregateRawToRollups(scope, bucket string, rows []metricsRawRow) []StatRollup {
	if len(rows) == 0 {
		return nil
	}
	width := metricsBucketDuration(bucket)

	// Sort chronologically by Subject + NodeID + Timestamp so consecutive rate
	// intervals are accurate per series.
	sorted := make([]metricsRawRow, len(rows))
	copy(sorted, rows)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Subject != sorted[j].Subject {
			return sorted[i].Subject < sorted[j].Subject
		}
		if sorted[i].NodeID != sorted[j].NodeID {
			return sorted[i].NodeID < sorted[j].NodeID
		}
		return sorted[i].Timestamp.Before(sorted[j].Timestamp)
	})

	type bucketKey struct {
		Subject     string
		NodeID      string
		BucketStart int64
	}
	type acc struct {
		key         bucketKey
		bucketStart time.Time
		cpuSum      float64
		cpuMax      float64
		memSum      int64
		memMax      int64
		rxRateSum   float64
		txRateSum   float64
		readRateSum float64
		wrRateSum   float64
		count       int
	}

	buckets := make(map[bucketKey]*acc)
	var keys []bucketKey

	for i, r := range sorted {
		dt := metricsDefaultSampleSeconds
		if i > 0 && sorted[i-1].Subject == r.Subject && sorted[i-1].NodeID == r.NodeID {
			elapsed := r.Timestamp.Sub(sorted[i-1].Timestamp).Seconds()
			if elapsed >= metricsMinIntervalSeconds && elapsed <= metricsMaxIntervalSeconds {
				dt = elapsed
			}
		}

		bs := r.Timestamp.UTC().Truncate(width)
		k := bucketKey{Subject: r.Subject, NodeID: r.NodeID, BucketStart: bs.Unix()}
		a, ok := buckets[k]
		if !ok {
			a = &acc{key: k, bucketStart: bs, cpuMax: r.CPU, memMax: r.Memory}
			buckets[k] = a
			keys = append(keys, k)
		}
		a.cpuSum += r.CPU
		if r.CPU > a.cpuMax {
			a.cpuMax = r.CPU
		}
		a.memSum += r.Memory
		if r.Memory > a.memMax {
			a.memMax = r.Memory
		}
		a.rxRateSum += metricsNonNegRate(r.NetRxBytes, dt)
		a.txRateSum += metricsNonNegRate(r.NetTxBytes, dt)
		a.readRateSum += metricsNonNegRate(r.DiskReadBytes, dt)
		a.wrRateSum += metricsNonNegRate(r.DiskWriteBytes, dt)
		a.count++
	}

	sort.Slice(keys, func(i, j int) bool {
		if keys[i].BucketStart != keys[j].BucketStart {
			return keys[i].BucketStart < keys[j].BucketStart
		}
		if keys[i].Subject != keys[j].Subject {
			return keys[i].Subject < keys[j].Subject
		}
		return keys[i].NodeID < keys[j].NodeID
	})

	out := make([]StatRollup, 0, len(keys))
	for _, k := range keys {
		a := buckets[k]
		if a.count == 0 {
			continue
		}
		n := float64(a.count)
		out = append(out, StatRollup{
			Scope:         scope,
			Subject:       a.key.Subject,
			NodeID:        a.key.NodeID,
			Bucket:        bucket,
			BucketStart:   a.bucketStart,
			CPUAvg:        a.cpuSum / n,
			CPUMax:        a.cpuMax,
			MemAvg:        a.memSum / int64(a.count),
			MemMax:        a.memMax,
			NetRxRate:     a.rxRateSum / n,
			NetTxRate:     a.txRateSum / n,
			DiskReadRate:  a.readRateSum / n,
			DiskWriteRate: a.wrRateSum / n,
			Samples:       a.count,
		})
	}
	return out
}

func metricsUpsertRollups(rollups []StatRollup) error {
	return db.GormDB.Transaction(func(tx *gorm.DB) error {
		for _, r := range rollups {
			var existing StatRollup
			err := tx.
				Where("scope = ? AND subject = ? AND node_id = ? AND bucket = ? AND bucket_start = ?",
					r.Scope, r.Subject, r.NodeID, r.Bucket, r.BucketStart).
				Limit(1).Find(&existing).Error
			if err != nil {
				return err
			}
			if existing.ID == 0 {
				if err := tx.Create(&r).Error; err != nil {
					return err
				}
				continue
			}
			if err := tx.Model(&StatRollup{}).Where("id = ?", existing.ID).Updates(map[string]interface{}{
				"cpu_avg":         r.CPUAvg,
				"cpu_max":         r.CPUMax,
				"mem_avg":         r.MemAvg,
				"mem_max":         r.MemMax,
				"net_rx_rate":     r.NetRxRate,
				"net_tx_rate":     r.NetTxRate,
				"disk_read_rate":  r.DiskReadRate,
				"disk_write_rate": r.DiskWriteRate,
				"samples":         r.Samples,
			}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// metricsRollupMaxRawRows bounds the raw rows loaded per rollup cycle.
const metricsRollupMaxRawRows = 200000

// metricsLoadRawRows pages raw stat rows since the given time into normalized rows.
func metricsLoadRawRows[T any](since time.Time, convert func(T) metricsRawRow) ([]metricsRawRow, error) {
	var rows []metricsRawRow
	var batch []T
	res := db.GormDB.Where("timestamp >= ?", since).FindInBatches(&batch, 10000, func(_ *gorm.DB, _ int) error {
		for _, s := range batch {
			rows = append(rows, convert(s))
		}
		if len(rows) >= metricsRollupMaxRawRows {
			return errMetricsRollupRowCap
		}
		return nil
	})
	if res.Error != nil && !errors.Is(res.Error, errMetricsRollupRowCap) {
		return nil, res.Error
	}
	return rows, nil
}

var errMetricsRollupRowCap = errors.New("rollup raw row cap reached")

// metricsRunRollupsCycle builds 5m and 1h rollups from recent raw Stat and
// SystemStat rows and prunes expired rollup buckets.
func metricsRunRollupsCycle(now time.Time) {
	if db.GormDB == nil {
		return
	}
	// Start at the previous whole hour so every 1h bucket we rewrite is fully
	// covered by raw rows; a partial window would overwrite it with partial data.
	since := now.UTC().Truncate(time.Hour).Add(-time.Hour)

	sysRows, err := metricsLoadRawRows(since, func(s db.SystemStat) metricsRawRow {
		return metricsRawRow{
			Subject:        "__HOST__",
			NodeID:         s.NodeID,
			Timestamp:      s.Timestamp,
			CPU:            s.CPU,
			Memory:         s.Memory,
			NetRxBytes:     s.NetRxBytes,
			NetTxBytes:     s.NetTxBytes,
			DiskReadBytes:  s.DiskReadBytes,
			DiskWriteBytes: s.DiskWriteBytes,
		}
	})
	if err != nil {
		log.Printf("[Metrics] system rollup load error: %v", err)
	} else if len(sysRows) > 0 {
		if err := metricsUpsertRollups(metricsAggregateRawToRollups("system", metricsRollupBucket5m, sysRows)); err != nil {
			log.Printf("[Metrics] system 5m rollup error: %v", err)
		}
		if err := metricsUpsertRollups(metricsAggregateRawToRollups("system", metricsRollupBucket1h, sysRows)); err != nil {
			log.Printf("[Metrics] system 1h rollup error: %v", err)
		}
	}

	ctrRows, err := metricsLoadRawRows(since, func(s db.Stat) metricsRawRow {
		return metricsRawRow{
			Subject:        s.ContainerID,
			NodeID:         s.NodeID,
			Timestamp:      s.Timestamp,
			CPU:            s.CPU,
			Memory:         s.Memory,
			NetRxBytes:     s.NetRxBytes,
			NetTxBytes:     s.NetTxBytes,
			DiskReadBytes:  s.DiskReadBytes,
			DiskWriteBytes: s.DiskWriteBytes,
		}
	})
	if err != nil {
		log.Printf("[Metrics] container rollup load error: %v", err)
	} else if len(ctrRows) > 0 {
		if err := metricsUpsertRollups(metricsAggregateRawToRollups("container", metricsRollupBucket5m, ctrRows)); err != nil {
			log.Printf("[Metrics] container 5m rollup error: %v", err)
		}
		if err := metricsUpsertRollups(metricsAggregateRawToRollups("container", metricsRollupBucket1h, ctrRows)); err != nil {
			log.Printf("[Metrics] container 1h rollup error: %v", err)
		}
	}

	metricsPruneRollups(now)
}

func metricsPruneRollups(now time.Time) {
	if db.GormDB == nil {
		return
	}
	cutoff5m := now.UTC().AddDate(0, 0, -metricsRollup5mRetentionDays)
	cutoff1h := now.UTC().AddDate(0, 0, -metricsRollup1hRetentionDays)
	db.GormDB.Where("bucket IN ? AND bucket_start < ?", []string{metricsRollupBucket1m, metricsRollupBucket5m}, cutoff5m).Delete(&StatRollup{})
	db.GormDB.Where("bucket = ? AND bucket_start < ?", metricsRollupBucket1h, cutoff1h).Delete(&StatRollup{})
}

func metricsRollupWorkerMain(ctx context.Context, _ *client.Client) {
	metricsRunRollupsCycle(time.Now().UTC())
	ticker := time.NewTicker(metricsRollupWorkerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			metricsRunRollupsCycle(now)
		}
	}
}

// metricsQueryContainerHistory returns container history rows (DESC) using
// rollups when the requested time span warrants it, falling back to raw
// db.Stat rows if rollups are not yet populated.
func metricsQueryContainerHistory(longID, nodeID string, hasNodeFilter bool, fromTime, toTime time.Time, hasRange bool, window time.Duration) ([]map[string]interface{}, error) {
	effectiveFrom, effectiveTo := fromTime, toTime
	if !hasRange {
		effectiveTo = time.Now().UTC()
		if window > 0 {
			effectiveFrom = effectiveTo.Add(-window)
		}
	}
	bucket := metricsChooseResolution(effectiveFrom, effectiveTo)
	if bucket != "" {
		var rollups []StatRollup
		q := db.GormDB.Where("scope = ? AND subject = ? AND bucket = ?", "container", longID, bucket)
		if hasNodeFilter {
			q = q.Where("node_id = ? OR node_id = ''", nodeID)
		}
		if hasRange {
			q = q.Where("bucket_start BETWEEN ? AND ?", fromTime.UTC(), toTime.UTC())
		} else if window > 0 {
			q = q.Where("bucket_start >= ?", effectiveFrom)
		}
		if err := q.Order("bucket_start DESC").		Limit(5000).Find(&rollups).Error; err == nil && len(rollups) > 0 {
			durSec := metricsBucketDuration(bucket).Seconds()
			results := make([]map[string]interface{}, 0, len(rollups))
			for _, r := range rollups {
				results = append(results, map[string]interface{}{
					"cpu":             r.CPUAvg,
					"cpu_max":         r.CPUMax,
					"memory":          r.MemAvg,
					"memory_max":      r.MemMax,
					"net_rx":          int64(r.NetRxRate * durSec),
					"net_tx":          int64(r.NetTxRate * durSec),
					"disk_read":       int64(r.DiskReadRate * durSec),
					"disk_write":      int64(r.DiskWriteRate * durSec),
					"net_rx_rate":     r.NetRxRate,
					"net_tx_rate":     r.NetTxRate,
					"disk_read_rate":  r.DiskReadRate,
					"disk_write_rate": r.DiskWriteRate,
					"resolution":      bucket,
					"samples":         r.Samples,
					"timestamp":       r.BucketStart,
				})
			}
			return results, nil
		}
	}

	var stats []db.Stat
	query := db.GormDB.Where("container_id = ?", longID)
	if hasNodeFilter {
		query = query.Where("node_id = ? OR node_id = ''", nodeID)
	}
	if hasRange {
		query = query.Where("timestamp BETWEEN ? AND ?", fromTime.UTC(), toTime.UTC())
	} else if window > 0 {
		query = query.Where("timestamp >= ?", time.Now().UTC().Add(-window))
	}
	if err := query.Order("timestamp DESC").Limit(200).Find(&stats).Error; err != nil {
		return nil, err
	}
	rates := metricsContainerStatRates(stats)
	results := make([]map[string]interface{}, 0, len(stats))
	for i, s := range stats {
		results = append(results, map[string]interface{}{
			"cpu":             s.CPU,
			"memory":          s.Memory,
			"net_rx":          s.NetRxBytes,
			"net_tx":          s.NetTxBytes,
			"disk_read":       s.DiskReadBytes,
			"disk_write":      s.DiskWriteBytes,
			"net_rx_rate":     rates[i].NetRxRate,
			"net_tx_rate":     rates[i].NetTxRate,
			"disk_read_rate":  rates[i].DiskReadRate,
			"disk_write_rate": rates[i].DiskWriteRate,
			"resolution":      "raw",
			"timestamp":       s.Timestamp,
		})
	}
	return results, nil
}

// metricsQuerySystemHistory returns host-level history rows (DESC) using rollups
// when the requested time span warrants it, falling back to raw db.SystemStat.
func metricsQuerySystemHistory(nodeFilter string, hasNodeFilter bool, isLocalNode bool, fromTime, toTime time.Time, hasRange bool, since time.Time) ([]map[string]interface{}, error) {
	effectiveFrom, effectiveTo := since, time.Now().UTC()
	if hasRange {
		effectiveFrom, effectiveTo = fromTime, toTime
	}
	bucket := metricsChooseResolution(effectiveFrom, effectiveTo)
	if bucket != "" {
		var rollups []StatRollup
		q := db.GormDB.Where("scope = ? AND subject = ? AND bucket = ?", "system", "__HOST__", bucket)
		if hasNodeFilter {
			if isLocalNode {
				q = q.Where("node_id = ? OR node_id = ''", nodeFilter)
			} else {
				q = q.Where("node_id = ?", nodeFilter)
			}
		}
		if hasRange {
			q = q.Where("bucket_start BETWEEN ? AND ?", fromTime.UTC(), toTime.UTC())
		} else {
			q = q.Where("bucket_start >= ?", since)
		}
		if err := q.Order("bucket_start DESC").		Limit(5000).Find(&rollups).Error; err == nil && len(rollups) > 0 {
			durSec := metricsBucketDuration(bucket).Seconds()
			history := make([]map[string]interface{}, 0, len(rollups))
			for _, r := range rollups {
				history = append(history, map[string]interface{}{
					"node_id":         r.NodeID,
					"cpu":             r.CPUAvg,
					"cpu_max":         r.CPUMax,
					"memory":          r.MemAvg,
					"memory_max":      r.MemMax,
					"net_rx":          int64(r.NetRxRate * durSec),
					"net_tx":          int64(r.NetTxRate * durSec),
					"disk_read":       int64(r.DiskReadRate * durSec),
					"disk_write":      int64(r.DiskWriteRate * durSec),
					"net_rx_rate":     r.NetRxRate,
					"net_tx_rate":     r.NetTxRate,
					"disk_read_rate":  r.DiskReadRate,
					"disk_write_rate": r.DiskWriteRate,
					"resolution":      bucket,
					"samples":         r.Samples,
					"timestamp":       r.BucketStart,
				})
			}
			return history, nil
		}
	}

	var systemStats []db.SystemStat
	query := db.GormDB
	if hasNodeFilter {
		if isLocalNode {
			query = query.Where("node_id = ? OR node_id = ''", nodeFilter)
		} else {
			query = query.Where("node_id = ?", nodeFilter)
		}
	}
	if hasRange {
		query = query.Where("timestamp BETWEEN ? AND ?", fromTime.UTC(), toTime.UTC())
	} else {
		query = query.Where("timestamp >= ?", since)
	}
	if err := query.Order("timestamp DESC").Limit(5000).Find(&systemStats).Error; err != nil {
		return nil, err
	}
	rates := metricsSystemStatRates(systemStats)
	history := make([]map[string]interface{}, 0, len(systemStats))
	for i, stat := range systemStats {
		history = append(history, map[string]interface{}{
			"node_id":         stat.NodeID,
			"cpu":             stat.CPU,
			"memory":          stat.Memory,
			"net_rx":          stat.NetRxBytes,
			"net_tx":          stat.NetTxBytes,
			"disk_read":       stat.DiskReadBytes,
			"disk_write":      stat.DiskWriteBytes,
			"net_rx_rate":     rates[i].NetRxRate,
			"net_tx_rate":     rates[i].NetTxRate,
			"disk_read_rate":  rates[i].DiskReadRate,
			"disk_write_rate": rates[i].DiskWriteRate,
			"resolution":      "raw",
			"timestamp":       stat.Timestamp,
		})
	}
	return history, nil
}
