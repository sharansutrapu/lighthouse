package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
)

const (
	logsDefaultPageLimit = 100
	logsMaxPageLimit     = 500
	logsMaxPageBytes     = 2 << 20   // 2 MiB per page response
	logsMaxReadBytes     = 256 << 20 // 256 MiB max scanned per request
	logsMaxDownloadBytes = 32 << 20  // 32 MiB max download per request
	logsMaxCountBytes    = 1 << 30   // 1 GiB max count scan
	logsMaxLineBytes     = 64 << 10  // 64 KiB max single line length
	logsRequestTimeout   = 30 * time.Second
	logsDownloadTimeout  = 90 * time.Second

	logsHeaderTruncated  = "X-LightHouse-Log-Truncated"
	logsHeaderNextCursor = "X-LightHouse-Log-Next-Cursor"
	logsHeaderPrevCursor = "X-LightHouse-Log-Prev-Cursor"
)

var errLogsStop = errors.New("logs stop reading")

// logsCursor represents a timestamp+offset position in a container's log stream
// so paging across lines that share the exact same nanosecond timestamp never stalls.
type logsCursor struct {
	ts     time.Time
	offset int
	set    bool
}

type logsPageQuery struct {
	before logsCursor
	after  logsCursor
	limit  int
}

func logsParseCursor(raw string) (logsCursor, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return logsCursor{}, nil
	}
	tsPart := raw
	offset := 0
	if idx := strings.LastIndexByte(raw, '|'); idx >= 0 {
		tsPart = raw[:idx]
		offStr := raw[idx+1:]
		n, err := strconv.Atoi(offStr)
		if err != nil || n < 0 {
			return logsCursor{}, fmt.Errorf("invalid cursor offset")
		}
		offset = n
	}

	if t, err := time.Parse(time.RFC3339Nano, tsPart); err == nil {
		return logsCursor{ts: t.UTC(), offset: offset, set: true}, nil
	}
	if t, err := time.Parse(time.RFC3339, tsPart); err == nil {
		return logsCursor{ts: t.UTC(), offset: offset, set: true}, nil
	}
	if unix, err := strconv.ParseInt(tsPart, 10, 64); err == nil {
		return logsCursor{ts: time.Unix(unix, 0).UTC(), offset: offset, set: true}, nil
	}
	return logsCursor{}, fmt.Errorf("invalid timestamp format")
}

func logsFormatCursor(ts time.Time, offset int) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format(time.RFC3339Nano) + "|" + strconv.Itoa(offset)
}

func logsParseTimestamp(line string) (time.Time, bool) {
	sp := strings.IndexByte(line, ' ')
	token := line
	if sp >= 0 {
		token = line[:sp]
	}
	if token == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, token); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, token); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

func logsParsePageQuery(c echo.Context) (logsPageQuery, error) {
	var q logsPageQuery
	beforeRaw := c.QueryParam("before")
	if beforeRaw == "" {
		beforeRaw = c.QueryParam("until")
	}
	afterRaw := c.QueryParam("after")
	if afterRaw == "" {
		afterRaw = c.QueryParam("since")
	}

	var err error
	if q.before, err = logsParseCursor(beforeRaw); err != nil {
		return q, fmt.Errorf("invalid 'until' timestamp format")
	}
	if q.after, err = logsParseCursor(afterRaw); err != nil {
		return q, fmt.Errorf("invalid 'since' timestamp format")
	}
	if q.before.set && q.after.set && q.after.ts.After(q.before.ts) {
		return q, fmt.Errorf("'since' must not be after 'until'")
	}

	limit := logsDefaultPageLimit
	if rawLimit := c.QueryParam("limit"); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			limit = n
		}
	} else if rawTail := c.QueryParam("tail"); rawTail != "" {
		if n, err := strconv.Atoi(rawTail); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > logsMaxPageLimit {
		limit = logsMaxPageLimit
	}
	q.limit = limit
	return q, nil
}

// logsLineWriter streams incoming bytes into complete lines without buffering
// the whole log stream in memory.
type logsLineWriter struct {
	partial []byte
	onLine  func(line string) bool
	stopped bool
}

func (w *logsLineWriter) Write(p []byte) (int, error) {
	if w.stopped {
		return 0, errLogsStop
	}
	total := len(p)
	for len(p) > 0 {
		nl := bytes.IndexByte(p, '\n')
		if nl < 0 {
			remain := logsMaxLineBytes - len(w.partial)
			if remain > 0 {
				if len(p) <= remain {
					w.partial = append(w.partial, p...)
				} else {
					w.partial = append(w.partial, p[:remain]...)
				}
			}
			break
		}
		chunk := p[:nl]
		if len(w.partial) > 0 {
			remain := logsMaxLineBytes - len(w.partial)
			if remain > 0 {
				if len(chunk) > remain {
					chunk = chunk[:remain]
				}
				w.partial = append(w.partial, chunk...)
			}
			line := strings.TrimRight(string(w.partial), "\r")
			w.partial = w.partial[:0]
			if !w.onLine(line) {
				w.stopped = true
				return total, errLogsStop
			}
		} else {
			if len(chunk) > logsMaxLineBytes {
				chunk = chunk[:logsMaxLineBytes]
			}
			line := strings.TrimRight(string(chunk), "\r")
			if !w.onLine(line) {
				w.stopped = true
				return total, errLogsStop
			}
		}
		p = p[nl+1:]
	}
	return total, nil
}

func (w *logsLineWriter) Flush() {
	if w.stopped || len(w.partial) == 0 {
		return
	}
	line := strings.TrimRight(string(w.partial), "\r")
	w.partial = w.partial[:0]
	if line != "" {
		w.onLine(line)
	}
}

func logsCopyDockerStream(dst io.Writer, src io.Reader, isTTY bool) error {
	if isTTY {
		_, err := io.Copy(dst, src)
		return err
	}
	br := bufio.NewReader(src)
	hdr, peekErr := br.Peek(8)
	if peekErr == nil && len(hdr) == 8 && hdr[0] <= 2 && hdr[1] == 0 && hdr[2] == 0 && hdr[3] == 0 {
		_, err := stdcopy.StdCopy(dst, dst, br)
		return err
	}
	_, err := io.Copy(dst, br)
	return err
}

func logsStreamReader(out io.Reader, isTTY bool, maxBytes int64, onLine func(string) bool) (bytesRead int64, err error) {
	lw := &logsLineWriter{onLine: onLine}
	cr := &logsCountingReader{r: io.LimitReader(out, maxBytes)}
	err = logsCopyDockerStream(lw, cr, isTTY)
	if errors.Is(err, errLogsStop) {
		err = nil
	} else {
		// The byte cap can cut a multiplexed frame in half; that is truncation, not failure.
		if errors.Is(err, io.ErrUnexpectedEOF) && cr.n >= maxBytes {
			err = nil
		}
		lw.Flush()
	}
	return cr.n, err
}

type logsCountingReader struct {
	r io.Reader
	n int64
}

func (c *logsCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// logsReadPage streams a bounded page of container logs from Docker.
func logsReadPage(ctx context.Context, cli *client.Client, containerID string, isTTY bool, q logsPageQuery) (lines []string, truncated bool, nextCursor string, prevCursor string, err error) {
	ctx, cancel := context.WithTimeout(ctx, logsRequestTimeout)
	defer cancel()

	opts := client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Timestamps: true,
		Follow:     false,
	}
	if q.before.set {
		opts.Until = q.before.ts.UTC().Format(time.RFC3339Nano)
	}
	if q.after.set {
		opts.Since = q.after.ts.UTC().Format(time.RFC3339Nano)
	}
	if !q.before.set && !q.after.set {
		opts.Tail = strconv.Itoa(q.limit)
	}

	out, err := cli.ContainerLogs(ctx, containerID, opts)
	if err != nil {
		return nil, false, "", "", err
	}
	defer out.Close()

	forward := q.after.set && !q.before.set
	ring := make([]string, 0, q.limit)
	ringBytes := 0
	afterSeenAtTS := 0
	var lastBeforeTS time.Time
	beforeCountAtTS := 0
	hasTimeFilter := q.before.set || q.after.set

	bytesRead, readErr := logsStreamReader(out, isTTY, logsMaxReadBytes, func(line string) bool {
		if line == "" {
			return true
		}
		if hasTimeFilter {
			ts, ok := logsParseTimestamp(line)
			if !ok {
				return true
			}
			if q.after.set {
				if ts.Before(q.after.ts) {
					return true
				}
				if ts.Equal(q.after.ts) {
					afterSeenAtTS++
					if afterSeenAtTS <= q.after.offset {
						return true
					}
				}
			}
			if q.before.set {
				if ts.After(q.before.ts) {
					return true
				}
				if ts.Equal(q.before.ts) {
					if !lastBeforeTS.Equal(ts) {
						lastBeforeTS = ts
						beforeCountAtTS = 0
					}
					beforeCountAtTS++
					if q.before.offset > 0 && beforeCountAtTS > q.before.offset {
						return true
					}
				}
			}
		}

		lineSize := len(line) + 1
		if forward {
			if len(ring) >= q.limit || (len(ring) > 0 && ringBytes+lineSize > logsMaxPageBytes) {
				truncated = true
				return false
			}
			ring = append(ring, line)
			ringBytes += lineSize
			return true
		}

		// Backward / tail mode: maintain bounded ring buffer of last q.limit lines & logsMaxPageBytes.
		if len(ring) >= q.limit {
			ringBytes -= len(ring[0]) + 1
			copy(ring, ring[1:])
			ring[len(ring)-1] = line
			ringBytes += lineSize
			truncated = true
		} else {
			ring = append(ring, line)
			ringBytes += lineSize
		}
		for len(ring) > 1 && ringBytes > logsMaxPageBytes {
			ringBytes -= len(ring[0]) + 1
			ring = ring[1:]
			truncated = true
		}
		return true
	})
	if readErr != nil {
		return nil, false, "", "", readErr
	}
	if bytesRead >= logsMaxReadBytes {
		truncated = true
	}

	if len(ring) > 0 {
		if firstTS, ok := logsParseTimestamp(ring[0]); ok {
			nextCursor = logsFormatCursor(firstTS, 0)
		}
		if lastTS, ok := logsParseTimestamp(ring[len(ring)-1]); ok {
			off := 0
			for i := len(ring) - 1; i >= 0; i-- {
				if ts, ok := logsParseTimestamp(ring[i]); ok && ts.Equal(lastTS) {
					off++
				} else {
					break
				}
			}
			prevCursor = logsFormatCursor(lastTS, off)
		}
	}
	return ring, truncated, nextCursor, prevCursor, nil
}

type logsByteLineCounter struct {
	lines     int64
	bytes     int64
	limit     int64
	truncated bool
}

func (c *logsByteLineCounter) Write(p []byte) (int, error) {
	if c.bytes+int64(len(p)) > c.limit {
		avail := c.limit - c.bytes
		if avail > 0 {
			c.lines += int64(bytes.Count(p[:avail], []byte{'\n'}))
			c.bytes += avail
		}
		c.truncated = true
		return 0, errLogsStop
	}
	c.lines += int64(bytes.Count(p, []byte{'\n'}))
	c.bytes += int64(len(p))
	return len(p), nil
}

// logsCountLines counts log lines in a streaming, memory-bounded way.
func logsCountLines(ctx context.Context, cli *client.Client, containerID string, isTTY bool) (int64, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, logsRequestTimeout)
	defer cancel()

	out, err := cli.ContainerLogs(ctx, containerID, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     false,
	})
	if err != nil {
		return 0, false, err
	}
	defer out.Close()

	counter := &logsByteLineCounter{limit: logsMaxCountBytes}
	err = logsCopyDockerStream(counter, out, isTTY)
	if errors.Is(err, errLogsStop) {
		err = nil
	}
	if err != nil {
		return 0, false, err
	}
	return counter.lines, counter.truncated, nil
}

// logsInspectIsTTY returns whether the container has TTY enabled.
func logsInspectIsTTY(ctx context.Context, cli *client.Client, id string) (bool, error) {
	insp, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return false, err
	}
	return insp.Container.Config != nil && insp.Container.Config.Tty, nil
}

// logsLimitedWriter stops a copy with errLogsStop once max bytes were written.
type logsLimitedWriter struct {
	w   io.Writer
	max int64
	n   int64
}

func (l *logsLimitedWriter) Write(p []byte) (int, error) {
	remain := l.max - l.n
	if remain <= 0 {
		return 0, errLogsStop
	}
	cut := int64(len(p)) > remain
	if cut {
		p = p[:remain]
	}
	n, err := l.w.Write(p)
	l.n += int64(n)
	if err == nil && cut {
		err = errLogsStop
	}
	return n, err
}

var logsFilenameUnsafeRe = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

// logsHandleBoundedDownload streams up to logsMaxDownloadBytes of demultiplexed
// log text to the HTTP response.
func logsHandleBoundedDownload(c echo.Context, cli *client.Client, id string) error {
	ctx, cancel := context.WithTimeout(c.Request().Context(), logsDownloadTimeout)
	defer cancel()

	isTTY, err := logsInspectIsTTY(ctx, cli, id)
	if err != nil {
		return err
	}
	out, err := cli.ContainerLogs(ctx, id, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Timestamps: true,
		Follow:     false,
	})
	if err != nil {
		return err
	}
	defer out.Close()

	name := logsFilenameUnsafeRe.ReplaceAllString(id, "_")
	c.Response().Header().Set(echo.HeaderContentDisposition, "attachment; filename=\""+name+"_full.log\"")
	c.Response().Header().Set(echo.HeaderContentType, "text/plain; charset=utf-8")
	c.Response().Header().Set("X-Content-Type-Options", "nosniff")
	c.Response().WriteHeader(http.StatusOK)

	err = logsCopyDockerStream(&logsLimitedWriter{w: c.Response().Writer, max: logsMaxDownloadBytes}, out, isTTY)
	if errors.Is(err, errLogsStop) {
		return nil
	}
	return err
}
