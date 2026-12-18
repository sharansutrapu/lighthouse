package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

const metricsPromMaxContainers = 250

type metricsPromContainerSample struct {
	Container      string
	Image          string
	Project        string
	Node           string
	CPUPercent     float64
	MemoryUsage    int64
	MemoryLimit    int64
	NetRxBytes     int64
	NetTxBytes     int64
	DiskReadBytes  int64
	DiskWriteBytes int64
	RestartCount   int
	Running        bool
	Healthy        bool
	UptimeSeconds  float64
}

// metricsEscapePromLabel escapes a Prometheus label value according to the
// Prometheus text exposition format: \, ", and newline.
func metricsEscapePromLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return v
}

func metricsPromLabels(s metricsPromContainerSample) string {
	return fmt.Sprintf(
		`container="%s",image="%s",project="%s",node="%s"`,
		metricsEscapePromLabel(s.Container),
		metricsEscapePromLabel(s.Image),
		metricsEscapePromLabel(s.Project),
		metricsEscapePromLabel(s.Node),
	)
}

// metricsAppendContainerPrometheus appends per-container Prometheus series to b.
// It enforces a cardinality cap of metricsPromMaxContainers and never exposes
// the LightHouse platform container's internals.
func metricsAppendContainerPrometheus(ctx context.Context, cli *client.Client, b *strings.Builder) {
	if cli == nil {
		return
	}
	res, err := cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return
	}

	type liveSnap struct {
		CPU            float64
		Memory         int64
		NetRxBytes     int64
		NetTxBytes     int64
		DiskReadBytes  int64
		DiskWriteBytes int64
	}
	liveStatsMu.RLock()
	statsMap := make(map[string]liveSnap, len(liveStatsCache))
	for k, v := range liveStatsCache {
		statsMap[k] = liveSnap(v)
	}
	liveStatsMu.RUnlock()

	node := NodeID
	if node == "" {
		node = "local"
	}

	// Sort deterministically by name so the cardinality cap yields a stable set.
	var items []struct {
		id      string
		name    string
		image   string
		state   string
		project string
	}
	for _, ctr := range res.Items {
		name := ""
		if len(ctr.Names) > 0 {
			name = strings.TrimPrefix(ctr.Names[0], "/")
		}
		if name == "" {
			name = ctr.ID
			if len(name) > 12 {
				name = name[:12]
			}
		}
		// Never expose the LightHouse platform container's internals.
		if isLightHouseSelfContainer(name, ctr.Image) {
			continue
		}
		project := ""
		if ctr.Labels != nil {
			project = ctr.Labels["com.docker.compose.project"]
		}
		items = append(items, struct {
			id      string
			name    string
			image   string
			state   string
			project string
		}{
			id:      ctr.ID,
			name:    name,
			image:   ctr.Image,
			state:   string(ctr.State),
			project: project,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].name != items[j].name {
			return items[i].name < items[j].name
		}
		return items[i].id < items[j].id
	})
	if len(items) > metricsPromMaxContainers {
		items = items[:metricsPromMaxContainers]
	}

	now := time.Now().UTC()
	samples := make([]metricsPromContainerSample, 0, len(items))
	for _, item := range items {
		running := strings.EqualFold(item.state, "running")
		st := statsMap[item.id]
		s := metricsPromContainerSample{
			Container:      item.name,
			Image:          item.image,
			Project:        item.project,
			Node:           node,
			CPUPercent:     st.CPU,
			MemoryUsage:    st.Memory,
			NetRxBytes:     st.NetRxBytes,
			NetTxBytes:     st.NetTxBytes,
			DiskReadBytes:  st.DiskReadBytes,
			DiskWriteBytes: st.DiskWriteBytes,
			Running:        running,
			Healthy:        running,
		}
		if insp, ierr := cli.ContainerInspect(ctx, item.id, client.ContainerInspectOptions{}); ierr == nil {
			if insp.Container.HostConfig != nil {
				s.MemoryLimit = insp.Container.HostConfig.Memory
			}
			s.RestartCount = insp.Container.RestartCount
			if insp.Container.State != nil {
				if insp.Container.State.Health != nil {
					s.Healthy = insp.Container.State.Health.Status == "healthy"
				}
				if running && insp.Container.State.StartedAt != "" {
					if startedAt, perr := time.Parse(time.RFC3339Nano, insp.Container.State.StartedAt); perr == nil {
						if up := now.Sub(startedAt).Seconds(); up > 0 {
							s.UptimeSeconds = up
						}
					}
				}
			}
		}
		samples = append(samples, s)
	}

	metricsFormatPromContainerSeries(b, samples)
}

// metricsFormatPromContainerSeries writes valid Prometheus text exposition
// lines for the provided container samples.
func metricsFormatPromContainerSeries(b *strings.Builder, samples []metricsPromContainerSample) {
	if len(samples) == 0 {
		return
	}
	if len(samples) > metricsPromMaxContainers {
		samples = samples[:metricsPromMaxContainers]
	}

	type metricDef struct {
		name  string
		help  string
		mtype string
		val   func(s metricsPromContainerSample) string
	}

	boolStr := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}

	defs := []metricDef{
		{
			name:  "lighthouse_container_cpu_percent",
			help:  "Current CPU usage percentage for the container",
			mtype: "gauge",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%.2f", s.CPUPercent) },
		},
		{
			name:  "lighthouse_container_memory_usage_bytes",
			help:  "Current memory usage in bytes for the container",
			mtype: "gauge",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%d", s.MemoryUsage) },
		},
		{
			name:  "lighthouse_container_memory_limit_bytes",
			help:  "Configured memory limit in bytes for the container (0 if unlimited)",
			mtype: "gauge",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%d", s.MemoryLimit) },
		},
		{
			name:  "lighthouse_container_net_rx_bytes_total",
			help:  "Cumulative network bytes received by the container",
			mtype: "counter",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%d", s.NetRxBytes) },
		},
		{
			name:  "lighthouse_container_net_tx_bytes_total",
			help:  "Cumulative network bytes transmitted by the container",
			mtype: "counter",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%d", s.NetTxBytes) },
		},
		{
			name:  "lighthouse_container_disk_read_bytes_total",
			help:  "Cumulative block I/O bytes read by the container",
			mtype: "counter",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%d", s.DiskReadBytes) },
		},
		{
			name:  "lighthouse_container_disk_write_bytes_total",
			help:  "Cumulative block I/O bytes written by the container",
			mtype: "counter",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%d", s.DiskWriteBytes) },
		},
		{
			name:  "lighthouse_container_restarts_total",
			help:  "Container restart count reported by Docker",
			mtype: "counter",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%d", s.RestartCount) },
		},
		{
			name:  "lighthouse_container_running",
			help:  "Whether the container is currently running (1 = running, 0 = otherwise)",
			mtype: "gauge",
			val:   func(s metricsPromContainerSample) string { return boolStr(s.Running) },
		},
		{
			name:  "lighthouse_container_healthy",
			help:  "Whether the container is healthy (1 = healthy or running without healthcheck, 0 = otherwise)",
			mtype: "gauge",
			val:   func(s metricsPromContainerSample) string { return boolStr(s.Healthy) },
		},
		{
			name:  "lighthouse_container_uptime_seconds",
			help:  "Container uptime in seconds since last start",
			mtype: "gauge",
			val:   func(s metricsPromContainerSample) string { return fmt.Sprintf("%.0f", s.UptimeSeconds) },
		},
	}

	for _, d := range defs {
		fmt.Fprintf(b, "# HELP %s %s\n", d.name, d.help)
		fmt.Fprintf(b, "# TYPE %s %s\n", d.name, d.mtype)
		for _, s := range samples {
			fmt.Fprintf(b, "%s{%s} %s\n", d.name, metricsPromLabels(s), d.val(s))
		}
	}
}
