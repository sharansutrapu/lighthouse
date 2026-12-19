package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/moby/moby/client"
)

const (
	metricsHostSampleInterval      = 5 * time.Minute
	metricsHostSampleRetentionDays = 90
	metricsForecastWarnDays        = 7.0
	metricsForecastMaxFitPoints    = 300
)

// metricsRecentHostSamples returns the newest `limit` samples since `since`,
// in chronological order.
func metricsRecentHostSamples(since time.Time, limit int) ([]HostSample, error) {
	var samples []HostSample
	if err := db.GormDB.Where("time >= ?", since).Order("time DESC").Limit(limit).Find(&samples).Error; err != nil {
		return nil, err
	}
	for i, j := 0, len(samples)-1; i < j; i, j = i+1, j-1 {
		samples[i], samples[j] = samples[j], samples[i]
	}
	return samples, nil
}

// HostSample stores periodic host filesystem and Docker disk-usage snapshots
// every 5 minutes for capacity forecasting.
type HostSample struct {
	ID                uint      `gorm:"primaryKey" json:"id"`
	Time              time.Time `gorm:"index" json:"time"`
	NodeID            string    `gorm:"index" json:"node_id"`
	FsUsedBytes       int64     `json:"fs_used_bytes"`
	FsTotalBytes      int64     `json:"fs_total_bytes"`
	DockerImagesBytes int64     `json:"docker_images_bytes"`
	VolumesBytes      int64     `json:"volumes_bytes"`
	ContainersBytes   int64     `json:"containers_bytes"`
	LogsBytes         int64     `json:"logs_bytes"`
}

func init() {
	db.RegisterModels(&HostSample{})
	db.RegisterAlertRuleSeeds(db.AlertRule{
		Name:                 "Capacity Forecast Critical",
		ContainerPattern:     "system",
		EventTypes:           "capacity_forecast",
		CooldownSeconds:      86400,
		EnableGenericWebhook: true,
		Enabled:              false,
	})
	RegisterFeatureRoutes(registerMetricsCapacityRoutes)
	RegisterFeatureWorker("metrics-capacity", metricsCapacityWorkerMain)
	RegisterFeatureMCP(registerMetricsCapacityMCP)
}

func registerMetricsCapacityRoutes(r *echo.Group, cli *client.Client) {
	r.GET("/capacity/summary", handleGETMetricsCapacitySummary(cli))
	r.GET("/capacity/containers", handleGETMetricsCapacityContainers(cli))
	r.GET("/capacity/forecast", handleGETMetricsCapacityForecast())
}

func registerMetricsCapacityMCP(s *server.MCPServer, cli *client.Client) {
	s.AddTool(mcp.NewTool("get_capacity_advice",
		mcp.WithDescription("Return container right-sizing recommendations (p50/p95/p99 CPU and memory vs limits, OOM near-misses, memory-leak detection) and host disk capacity forecast."),
	), mcpGetCapacityAdviceHandler(cli))
}

func metricsCanViewSystemCapacity(claims *UserClaims) bool {
	return claims != nil && (claims.IsAdmin || claims.CanViewSystemHealth)
}

// metricsPercentile returns the p-th percentile (0..100) from a slice using
// linear interpolation. Does not mutate the input slice.
func metricsPercentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)
	if len(sorted) == 1 || p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	rank := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	frac := rank - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

// metricsContainerSizingAdvice describes right-sizing and leak status for one container.
type metricsContainerSizingAdvice struct {
	ContainerID        string  `json:"container_id"`
	Name               string  `json:"name"`
	Image              string  `json:"image"`
	CPUP50             float64 `json:"cpu_p50"`
	CPUP95             float64 `json:"cpu_p95"`
	CPUP99             float64 `json:"cpu_p99"`
	CPULimitCores      float64 `json:"cpu_limit_cores"`
	MemP50Bytes        int64   `json:"mem_p50_bytes"`
	MemP95Bytes        int64   `json:"mem_p95_bytes"`
	MemP99Bytes        int64   `json:"mem_p99_bytes"`
	MemLimitBytes      int64   `json:"mem_limit_bytes"`
	SuggestedMemMB     int64   `json:"suggested_mem_mb"`
	SuggestedCPUs      float64 `json:"suggested_cpus"`
	FreedRAMBytes      int64   `json:"freed_ram_bytes"`
	OOMNearMiss        bool    `json:"oom_near_miss"`
	CPUThrottlingRisk  bool    `json:"cpu_throttling_risk"`
	MemoryLeakSuspect  bool    `json:"memory_leak_suspect"`
	Status             string  `json:"status"` // "optimal" | "overprovisioned" | "underprovisioned" | "unbounded"
	Recommendation     string  `json:"recommendation"`
	ApplyOpID          string  `json:"apply_op_id"`
	Samples            int     `json:"samples"`
}

func metricsFormatMBorGB(bytes int64) string {
	mb := float64(bytes) / (1024 * 1024)
	if mb >= 1024 {
		return fmt.Sprintf("%.1f GB", mb/1024)
	}
	return fmt.Sprintf("%.0f MB", mb)
}

// metricsRoundUpMB rounds a byte count up to a clean MB tier (at least 16 MB).
func metricsRoundUpMB(bytes int64) int64 {
	mb := int64(math.Ceil(float64(bytes) / (1024 * 1024)))
	if mb < 16 {
		return 16
	}
	switch {
	case mb <= 128:
		return ((mb + 15) / 16) * 16
	case mb <= 512:
		return ((mb + 31) / 32) * 32
	case mb <= 2048:
		return ((mb + 63) / 64) * 64
	default:
		return ((mb + 127) / 128) * 128
	}
}

// metricsDetectMemoryLeak returns true if chronological memory samples show
// sustained monotonic growth (>= 6 samples, positive net growth >= 20%, and
// >= 75% of consecutive steps non-decreasing).
func metricsDetectMemoryLeak(memSamples []int64) bool {
	if len(memSamples) < 6 {
		return false
	}
	first := memSamples[0]
	last := memSamples[len(memSamples)-1]
	if first <= 0 || last <= first {
		return false
	}
	if float64(last-first)/float64(first) < 0.20 {
		return false
	}
	nonDecreasing := 0
	for i := 1; i < len(memSamples); i++ {
		if memSamples[i] >= memSamples[i-1] {
			nonDecreasing++
		}
	}
	ratio := float64(nonDecreasing) / float64(len(memSamples)-1)
	return ratio >= 0.75
}

// metricsBuildContainerAdvice computes percentiles, leak/OOM/throttling flags,
// and right-sizing recommendations for a container.
func metricsBuildContainerAdvice(id, name, image string, memLimit int64, nanoCPUs int64, oomKilled bool, cpuSamples []float64, memSamples []int64) metricsContainerSizingAdvice {
	memFloats := make([]float64, len(memSamples))
	for i, m := range memSamples {
		memFloats[i] = float64(m)
	}
	cpuP50 := metricsPercentile(cpuSamples, 50)
	cpuP95 := metricsPercentile(cpuSamples, 95)
	cpuP99 := metricsPercentile(cpuSamples, 99)
	memP50 := int64(metricsPercentile(memFloats, 50))
	memP95 := int64(metricsPercentile(memFloats, 95))
	memP99 := int64(metricsPercentile(memFloats, 99))

	cpuLimitCores := float64(nanoCPUs) / 1e9
	oomNear := oomKilled || (memLimit > 0 && float64(memP99) >= 0.90*float64(memLimit))
	cpuThrottle := cpuLimitCores > 0 && cpuP99 >= cpuLimitCores*90.0
	leak := metricsDetectMemoryLeak(memSamples)

	// Target memory = max(2x p99, 64 MB) with a 25% safety headroom minimum.
	targetMemBytes := memP99 * 2
	if targetMemBytes < 64*1024*1024 && memP99 > 0 {
		targetMemBytes = 64 * 1024 * 1024
	}
	suggestedMemMB := metricsRoundUpMB(targetMemBytes)
	suggestedMemBytes := suggestedMemMB * 1024 * 1024

	suggestedCPUs := math.Max(0.25, math.Ceil((cpuP99/100.0)*2*4)/4)

	adv := metricsContainerSizingAdvice{
		ContainerID:       id,
		Name:              name,
		Image:             image,
		CPUP50:            math.Round(cpuP50*10) / 10,
		CPUP95:            math.Round(cpuP95*10) / 10,
		CPUP99:            math.Round(cpuP99*10) / 10,
		CPULimitCores:     math.Round(cpuLimitCores*100) / 100,
		MemP50Bytes:       memP50,
		MemP95Bytes:       memP95,
		MemP99Bytes:       memP99,
		MemLimitBytes:     memLimit,
		SuggestedMemMB:    suggestedMemMB,
		SuggestedCPUs:     suggestedCPUs,
		OOMNearMiss:       oomNear,
		CPUThrottlingRisk: cpuThrottle,
		MemoryLeakSuspect: leak,
		ApplyOpID:         "container.set_limits",
		Samples:           len(memSamples),
	}

	switch {
	case len(memSamples) == 0:
		adv.Status = "optimal"
		adv.Recommendation = "Insufficient historical samples for sizing advice"
	case oomNear:
		adv.Status = "underprovisioned"
		adv.Recommendation = fmt.Sprintf("p99 %s near limit %s -> raise memory limit to %d MB",
			metricsFormatMBorGB(memP99), metricsFormatMBorGB(memLimit), suggestedMemMB)
	case memLimit <= 0:
		adv.Status = "unbounded"
		adv.Recommendation = fmt.Sprintf("p99 %s with no memory limit -> suggest %d MB",
			metricsFormatMBorGB(memP99), suggestedMemMB)
	case memLimit > 0 && float64(suggestedMemBytes) <= 0.70*float64(memLimit):
		adv.Status = "overprovisioned"
		adv.FreedRAMBytes = memLimit - suggestedMemBytes
		adv.Recommendation = fmt.Sprintf("p99 %s over the sampled period, limit %s -> suggest %d MB",
			metricsFormatMBorGB(memP99), metricsFormatMBorGB(memLimit), suggestedMemMB)
	default:
		adv.Status = "optimal"
		adv.Recommendation = fmt.Sprintf("p99 %s within healthy range of %s limit",
			metricsFormatMBorGB(memP99), metricsFormatMBorGB(memLimit))
	}
	return adv
}

// metricsDiskForecastResult summarizes host disk trend and top growers.
type metricsDiskForecastResult struct {
	Status          string               `json:"status"` // "critical" | "warning" | "ok" | "insufficient_data"
	DaysUntilFull   *float64             `json:"days_until_full"`
	DailyGrowthBytes float64             `json:"daily_growth_bytes"`
	UsedBytes       int64                `json:"used_bytes"`
	TotalBytes      int64                `json:"total_bytes"`
	UsedPercent     float64              `json:"used_percent"`
	Message         string               `json:"message"`
	Growers         []metricsDiskGrower  `json:"growers"`
	Samples         int                  `json:"samples"`
}

type metricsDiskGrower struct {
	Category    string `json:"category"`
	Bytes       int64  `json:"bytes"`
	GrowthBytes int64  `json:"growth_bytes"`
}

// metricsComputeDiskForecast uses Theil-Sen median slope over HostSample rows
// (ordered chronologically) to estimate days until full robustly against noise.
func metricsComputeDiskForecast(samples []HostSample) metricsDiskForecastResult {
	if len(samples) == 0 {
		return metricsDiskForecastResult{
			Status:  "insufficient_data",
			Message: "Insufficient host disk samples for forecast",
		}
	}
	latest := samples[len(samples)-1]
	usedPct := 0.0
	if latest.FsTotalBytes > 0 {
		usedPct = float64(latest.FsUsedBytes) * 100.0 / float64(latest.FsTotalBytes)
	}

	first := samples[0]
	growers := []metricsDiskGrower{
		{Category: "volumes", Bytes: latest.VolumesBytes, GrowthBytes: latest.VolumesBytes - first.VolumesBytes},
		{Category: "images", Bytes: latest.DockerImagesBytes, GrowthBytes: latest.DockerImagesBytes - first.DockerImagesBytes},
		{Category: "containers", Bytes: latest.ContainersBytes, GrowthBytes: latest.ContainersBytes - first.ContainersBytes},
		{Category: "logs", Bytes: latest.LogsBytes, GrowthBytes: latest.LogsBytes - first.LogsBytes},
	}
	sort.Slice(growers, func(i, j int) bool {
		if growers[i].GrowthBytes != growers[j].GrowthBytes {
			return growers[i].GrowthBytes > growers[j].GrowthBytes
		}
		return growers[i].Bytes > growers[j].Bytes
	})

	if len(samples) < 3 || latest.Time.Sub(first.Time) < 10*time.Minute {
		return metricsDiskForecastResult{
			Status:      "insufficient_data",
			UsedBytes:   latest.FsUsedBytes,
			TotalBytes:  latest.FsTotalBytes,
			UsedPercent: math.Round(usedPct*10) / 10,
			Message:     "Insufficient time span for reliable disk forecast",
			Growers:     growers,
			Samples:     len(samples),
		}
	}

	// Theil-Sen is O(n^2); evenly thin long series (keeping first and last).
	fit := samples
	if len(fit) > metricsForecastMaxFitPoints {
		thinned := make([]HostSample, 0, metricsForecastMaxFitPoints)
		step := float64(len(samples)-1) / float64(metricsForecastMaxFitPoints-1)
		for k := 0; k < metricsForecastMaxFitPoints; k++ {
			thinned = append(thinned, samples[int(math.Round(float64(k)*step))])
		}
		fit = thinned
	}

	// Theil-Sen median slope (bytes per day)
	var slopes []float64
	for i := 0; i < len(fit); i++ {
		for j := i + 1; j < len(fit); j++ {
			dtDays := fit[j].Time.Sub(fit[i].Time).Hours() / 24.0
			if dtDays <= 0 {
				continue
			}
			slopes = append(slopes, float64(fit[j].FsUsedBytes-fit[i].FsUsedBytes)/dtDays)
		}
	}
	if len(slopes) == 0 {
		return metricsDiskForecastResult{
			Status:      "insufficient_data",
			UsedBytes:   latest.FsUsedBytes,
			TotalBytes:  latest.FsTotalBytes,
			UsedPercent: math.Round(usedPct*10) / 10,
			Message:     "Insufficient disk samples",
			Growers:     growers,
			Samples:     len(samples),
		}
	}
	dailyGrowth := metricsPercentile(slopes, 50)
	res := metricsDiskForecastResult{
		Status:           "ok",
		DailyGrowthBytes: dailyGrowth,
		UsedBytes:        latest.FsUsedBytes,
		TotalBytes:       latest.FsTotalBytes,
		UsedPercent:      math.Round(usedPct*10) / 10,
		Growers:          growers,
		Samples:          len(samples),
	}

	remaining := float64(latest.FsTotalBytes - latest.FsUsedBytes)
	if remaining <= 0 && latest.FsTotalBytes > 0 {
		zero := 0.0
		res.DaysUntilFull = &zero
		res.Status = "critical"
		res.Message = "Disk is full"
		return res
	}
	if dailyGrowth <= 1024*1024 { // <= 1 MB/day is effectively flat/shrinking
		res.Message = "Disk usage is stable"
		return res
	}
	days := math.Round((remaining/dailyGrowth)*10) / 10
	res.DaysUntilFull = &days
	if days < metricsForecastWarnDays {
		res.Status = "critical"
		res.Message = fmt.Sprintf("Disk projected full in %.1f days", days)
	} else if days < 30 {
		res.Status = "warning"
		res.Message = fmt.Sprintf("Disk projected full in %.1f days", days)
	} else {
		res.Message = fmt.Sprintf("Disk projected full in %.0f days", days)
	}
	return res
}

func metricsCollectHostSample(ctx context.Context, cli *client.Client) {
	if db.GormDB == nil {
		return
	}
	totalSize, usedSize, err := rootFilesystemUsage()
	if err != nil {
		return
	}
	sample := HostSample{
		Time:         time.Now().UTC(),
		NodeID:       NodeID,
		FsUsedBytes:  usedSize,
		FsTotalBytes: totalSize,
	}
	if cli != nil {
		if df, derr := cli.DiskUsage(ctx, client.DiskUsageOptions{}); derr == nil {
			if df.Images.TotalSize > 0 {
				sample.DockerImagesBytes = df.Images.TotalSize
			}
			if df.Volumes.TotalSize > 0 {
				sample.VolumesBytes = df.Volumes.TotalSize
			}
			if df.Containers.TotalSize > 0 {
				sample.ContainersBytes = df.Containers.TotalSize
			}
			for _, ctr := range df.Containers.Items {
				sample.LogsBytes += ctr.SizeRw
			}
		}
	}
	if err := db.GormDB.Create(&sample).Error; err != nil {
		log.Printf("metrics: failed to store host sample: %v", err)
		return
	}

	// Evaluate forecast and raise/resolve attention item.
	since := time.Now().UTC().AddDate(0, 0, -14)
	if recent, err := metricsRecentHostSamples(since, 4500); err == nil {
		fc := metricsComputeDiskForecast(recent)
		attKey := "capacity:forecast:disk"
		if fc.DaysUntilFull != nil && *fc.DaysUntilFull < metricsForecastWarnDays {
			_, _ = RaiseAttention(AttentionInput{
				Key:         attKey,
				Kind:        "capacity",
				Source:      "metrics",
				Severity:    AttentionHigh,
				Title:       fc.Message,
				Detail:      fmt.Sprintf("Host filesystem is %.1f%% full and growing at %s/day.", fc.UsedPercent, metricsFormatMBorGB(int64(fc.DailyGrowthBytes))),
				SubjectKind: "system",
				Subject:     "system",
				NodeID:      NodeID,
				Actions:     []AttentionAction{{Label: "Open Capacity Advisor", URL: "/capacity"}},
			})
			alerts.Global.TriggerSystemAlert("capacity_forecast", fc.Message)
		} else {
			_, _ = ResolveAttention(attKey, "Disk capacity forecast is healthy")
		}
	}
}

func metricsPruneHostSamples(now time.Time) {
	if db.GormDB == nil {
		return
	}
	cutoff := now.UTC().AddDate(0, 0, -metricsHostSampleRetentionDays)
	db.GormDB.Where("time < ?", cutoff).Delete(&HostSample{})
}

func metricsCapacityWorkerMain(ctx context.Context, cli *client.Client) {
	metricsCollectHostSample(ctx, cli)
	ticker := time.NewTicker(metricsHostSampleInterval)
	defer ticker.Stop()
	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			metricsCollectHostSample(ctx, cli)
			ticks++
			if ticks%12 == 0 {
				metricsPruneHostSamples(now)
			}
		}
	}
}

func metricsLoadContainerAdviceList(ctx context.Context, cli *client.Client, claims *UserClaims, forMCP bool) ([]metricsContainerSizingAdvice, error) {
	if cli == nil {
		return nil, nil
	}
	res, err := cli.ContainerList(ctx, client.ContainerListOptions{All: false})
	if err != nil {
		return nil, err
	}
	since := time.Now().UTC().AddDate(0, 0, -30)
	out := make([]metricsContainerSizingAdvice, 0, len(res.Items))

	for _, ctr := range res.Items {
		name := ""
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		if forMCP && isLightHouseSelfContainer(name, ctr.Image) {
			continue
		}
		if !claims.IsAdmin && isExcludedContainer(name, ctr.Image) {
			continue
		}
		if !claims.IsAdmin && !accessCanSee(claims, name, ctr.Image) {
			continue
		}

		var memLimit, nanoCPUs int64
		var oomKilled bool
		if insp, ierr := cli.ContainerInspect(ctx, ctr.ID, client.ContainerInspectOptions{}); ierr == nil {
			if insp.Container.HostConfig != nil {
				memLimit = insp.Container.HostConfig.Memory
				nanoCPUs = insp.Container.HostConfig.NanoCPUs
			}
			if insp.Container.State != nil {
				oomKilled = insp.Container.State.OOMKilled
			}
		}

		// Newest samples first so the cap trims the oldest data, then reversed
		// to chronological order for leak detection.
		var stats []db.Stat
		db.GormDB.Where("container_id = ? AND timestamp >= ?", ctr.ID, since).Order("timestamp DESC").Limit(2000).Find(&stats)
		cpuSamples := make([]float64, 0, len(stats))
		memSamples := make([]int64, 0, len(stats))
		for i := len(stats) - 1; i >= 0; i-- {
			cpuSamples = append(cpuSamples, stats[i].CPU)
			memSamples = append(memSamples, stats[i].Memory)
		}

		out = append(out, metricsBuildContainerAdvice(ctr.ID, name, ctr.Image, memLimit, nanoCPUs, oomKilled, cpuSamples, memSamples))
	}
	return out, nil
}

func handleGETMetricsCapacityContainers(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		advice, err := metricsLoadContainerAdviceList(c.Request().Context(), cli, claims, false)
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to compute container capacity advice")
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"containers": advice})
	}
}

func handleGETMetricsCapacityForecast() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !metricsCanViewSystemCapacity(claims) {
			return jsonError(c, http.StatusForbidden, "System health access required")
		}
		samples, err := metricsRecentHostSamples(time.Now().UTC().AddDate(0, 0, -30), 5000)
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to load host samples")
		}
		fc := metricsComputeDiskForecast(samples)
		return c.JSON(http.StatusOK, map[string]interface{}{
			"forecast": fc,
			"samples":  samples,
		})
	}
}

func handleGETMetricsCapacitySummary(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveCaller(c)
		if !ok {
			return nil
		}
		if !metricsCanViewSystemCapacity(claims) {
			return jsonError(c, http.StatusForbidden, "System health access required")
		}
		advice, err := metricsLoadContainerAdviceList(c.Request().Context(), cli, claims, false)
		if err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to compute capacity summary")
		}
		var totalFreedRAM int64
		var overprovisioned, underprovisioned, unbounded, leaks int
		for _, a := range advice {
			totalFreedRAM += a.FreedRAMBytes
			switch a.Status {
			case "overprovisioned":
				overprovisioned++
			case "underprovisioned":
				underprovisioned++
			case "unbounded":
				unbounded++
			}
			if a.MemoryLeakSuspect {
				leaks++
			}
		}

		samples, _ := metricsRecentHostSamples(time.Now().UTC().AddDate(0, 0, -30), 5000)
		fc := metricsComputeDiskForecast(samples)

		return c.JSON(http.StatusOK, map[string]interface{}{
			"containers_analyzed": len(advice),
			"overprovisioned":     overprovisioned,
			"underprovisioned":    underprovisioned,
			"unbounded":           unbounded,
			"memory_leaks":        leaks,
			"reclaimable_ram":     totalFreedRAM,
			"forecast":            fc,
		})
	}
}

func mcpGetCapacityAdviceHandler(cli *client.Client) server.ToolHandlerFunc {
	return func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		caller, denied := mcpCaller(ctx)
		if denied != nil {
			return denied, nil
		}
		advice, err := metricsLoadContainerAdviceList(ctx, cli, caller, true)
		if err != nil {
			return mcp.NewToolResultError("Failed to compute capacity advice"), nil
		}
		payload := map[string]interface{}{"containers": advice}
		if metricsCanViewSystemCapacity(caller) {
			samples, _ := metricsRecentHostSamples(time.Now().UTC().AddDate(0, 0, -30), 5000)
			payload["forecast"] = metricsComputeDiskForecast(samples)
		}
		b, _ := json.Marshal(payload)
		return mcp.NewToolResultText(string(b)), nil
	}
}
