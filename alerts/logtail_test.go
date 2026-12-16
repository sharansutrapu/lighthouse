package alerts

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// frame builds one Docker multiplexed log frame (stream 1 = stdout, 2 = stderr).
func frame(stream byte, payload string) []byte {
	h := make([]byte, 8)
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(payload)))
	return append(h, payload...)
}

// logsDocker answers the three Docker calls a tailer makes: inspect (reporting
// tty, or failing when inspect is nil), and the log stream itself.
func logsDocker(t *testing.T, inspect *string, logs []byte) *client.Client {
	t.Helper()
	transport := &dockerMockTransport{roundTripFunc: func(req *http.Request) (*http.Response, error) {
		header := http.Header{"Content-Type": []string{"application/json"}}
		switch {
		case strings.Contains(req.URL.Path, "/logs"):
			return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(bytes.NewReader(logs))}, nil
		case strings.HasSuffix(req.URL.Path, "/json") && inspect != nil:
			return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(*inspect))}, nil
		}
		return &http.Response{StatusCode: 500, Header: header, Body: io.NopCloser(strings.NewReader(`{"message":"no"}`))}, nil
	}}
	cli, err := client.NewClientWithOpts(client.WithHTTPClient(&http.Client{Transport: transport}))
	require.NoError(t, err)
	return cli
}

func ttyInspect(tty bool) *string {
	s := `{"Id":"abc123abc123abc123","Name":"/tail","Config":{"Tty":` + map[bool]string{true: "true", false: "false"}[tty] + `}}`
	return &s
}

// tail runs one tailer over logs and returns the alert details recorded for container.
func tail(t *testing.T, env *engineEnv, inspect *string, logs []byte, container string) []db.AlertHistory {
	t.Helper()
	env.am.cli = logsDocker(t, inspect, logs)
	env.am.addLogRule(t, container)
	env.am.activeTails = map[string]context.CancelFunc{}
	env.am.tailContainerLogs(context.Background(), "abc123abc123abc123", container)
	var rows []db.AlertHistory
	eventually(t, 3*time.Second, "log alert to be recorded", func() bool {
		rows = historyOf(container)
		return len(rows) > 0
	})
	return rows
}

func (am *AlertManager) addLogRule(t *testing.T, container string) {
	t.Helper()
	r := db.AlertRule{Name: "log " + container, ContainerPattern: "^" + container + "$", LogPattern: "ERROR", Enabled: true, CooldownSeconds: 1}
	require.NoError(t, db.GormDB.Create(&r).Error)
	am.ReloadRules()
}

func TestTailer_TTYContainerStreamIsReadAsRawLines(t *testing.T) {
	env := newEngine(t)
	// 'ERROR so' read as a frame header is a ~1.9 GB frame; the old tailer tried to allocate it.
	rows := tail(t, env, ttyInspect(true), []byte("ERROR something broke\nall fine\n"), "tty-box")
	require.Len(t, rows, 1)
	assert.Equal(t, "ERROR something broke", rows[0].Details)
}

func TestTailer_MultiplexedContainerStreamIsDemultiplexed(t *testing.T) {
	env := newEngine(t)
	logs := append(frame(1, "all fine\n"), frame(2, "ERROR on stderr\n")...)
	rows := tail(t, env, ttyInspect(false), logs, "mux-box")
	require.Len(t, rows, 1)
	assert.Equal(t, "ERROR on stderr", rows[0].Details)
}

func TestTailer_LinesSplitAcrossFramesAreReassembledPerStream(t *testing.T) {
	env := newEngine(t)
	// stdout and stderr interleave; each keeps its own partial line.
	logs := append(frame(1, "ERR"), frame(2, "all fine\n")...)
	logs = append(logs, frame(1, "OR split over frames\n")...)
	rows := tail(t, env, ttyInspect(false), logs, "split-box")
	require.Len(t, rows, 1)
	assert.Equal(t, "ERROR split over frames", rows[0].Details)
}

func TestTailer_WithoutInspectTheFirstBytesDecideTheFraming(t *testing.T) {
	t.Run("raw text", func(t *testing.T) {
		env := newEngine(t)
		rows := tail(t, env, nil, []byte("ERROR raw text without a header\n"), "sniff-raw")
		require.Len(t, rows, 1)
		assert.Equal(t, "ERROR raw text without a header", rows[0].Details)
	})
	t.Run("multiplexed", func(t *testing.T) {
		env := newEngine(t)
		rows := tail(t, env, nil, frame(1, "ERROR framed\n"), "sniff-mux")
		require.Len(t, rows, 1)
		assert.Equal(t, "ERROR framed", rows[0].Details)
	})
}

func TestTailer_AnOversizedLineIsCutAndDoesNotGrowMemory(t *testing.T) {
	env := newEngine(t)
	huge := "ERROR " + strings.Repeat("x", 3*maxLogLine) + "\nERROR second line\n"
	rows := tail(t, env, ttyInspect(true), []byte(huge), "huge-line")
	require.NotEmpty(t, rows)
	// Both lines matched (one burst, counted twice) and the details stay short.
	assert.Contains(t, rows[0].Details, "ERROR second line (x2 occurrences)")
	assert.LessOrEqual(t, len(rows[0].Details), 520)
}

func TestLineSplitter_KeepsAtMostMaxBytesOfALine(t *testing.T) {
	var lines []string
	s := &lineSplitter{max: 16, emit: func(l string) { lines = append(lines, l) }}
	_, _ = s.Write([]byte(strings.Repeat("a", 100)))
	assert.LessOrEqual(t, len(s.buf), 16, "memory is bounded while the line is still open")
	_, _ = s.Write([]byte(strings.Repeat("b", 100) + "\nshort\r\n\n"))
	assert.Equal(t, []string{strings.Repeat("a", 16) + "…", "short"}, lines, "oversized line is cut and marked; CRLF and blank lines are tidied")

	s.Write([]byte("partial"))
	s.flush()
	assert.Equal(t, "partial", lines[len(lines)-1], "a trailing partial line is not lost")
}

func TestMuxCapReader_CutsOversizedFramesAndStaysInSync(t *testing.T) {
	big := strings.Repeat("z", 1000)
	var stream []byte
	stream = append(stream, frame(1, "first\n")...)
	stream = append(stream, frame(1, big)...) // declared 1000 bytes, cap is 100
	stream = append(stream, frame(2, "after\n")...)

	var out, errOut bytes.Buffer
	_, err := stdcopy.StdCopy(&out, &errOut, &muxCapReader{r: bytes.NewReader(stream), max: 100})
	require.NoError(t, err)
	assert.Equal(t, "first\n"+strings.Repeat("z", 100), out.String())
	assert.Equal(t, "after\n", errOut.String(), "the frame after the oversized one is intact")
}

func TestMuxCapReader_RejectsAStreamThatIsNotFramed(t *testing.T) {
	var out bytes.Buffer
	_, err := stdcopy.StdCopy(&out, &out, &muxCapReader{r: strings.NewReader("ERROR plain text, not a frame header"), max: maxLogFrame})
	assert.ErrorIs(t, err, errBadMuxHeader)

	// A truncated header at the end of the stream is just the end of the stream.
	_, err = stdcopy.StdCopy(&out, &out, &muxCapReader{r: bytes.NewReader([]byte{1, 0, 0}), max: maxLogFrame})
	assert.NoError(t, err)
}

func TestMuxHeaderValid(t *testing.T) {
	assert.True(t, muxHeaderValid([]byte{1, 0, 0, 0, 0, 0, 0, 5}))
	assert.True(t, muxHeaderValid([]byte{3, 0, 0, 0, 0, 0, 0, 0}))
	assert.False(t, muxHeaderValid([]byte{4, 0, 0, 0, 0, 0, 0, 5}), "unknown stream type")
	assert.False(t, muxHeaderValid([]byte{1, 0, 1, 0, 0, 0, 0, 5}), "reserved bytes must be zero")
	assert.False(t, muxHeaderValid([]byte("ERROR so")))
	assert.False(t, muxHeaderValid([]byte{1, 0, 0}))
}
