package alerts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"strings"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"
)

// Bounds on what one log tailer keeps in memory.
const (
	// maxLogLine is the longest line kept for matching; the rest of a longer
	// line is dropped and the line is marked with an ellipsis.
	maxLogLine = 64 * 1024
	// maxLogFrame is the largest multiplexed frame passed through; a larger
	// frame is cut to this size and the stream stays in sync.
	maxLogFrame = 256 * 1024
)

var errBadMuxHeader = errors.New("alerts: log stream is not Docker-multiplexed")

// muxHeaderValid reports whether h starts like a Docker stream frame header:
// [stream type 0-3][three zero bytes][big-endian length].
func muxHeaderValid(h []byte) bool {
	return len(h) >= 8 && h[0] <= 3 && h[1] == 0 && h[2] == 0 && h[3] == 0
}

// muxCapReader passes a Docker multiplexed log stream through while capping the
// size of every frame, so a frame length can never make the demultiplexer
// allocate more than max bytes. An oversized frame is rewritten to carry only
// its first max bytes; the rest is read and dropped, which keeps the stream in
// sync. A header that is not a valid frame header ends the stream with an error.
type muxCapReader struct {
	r       io.Reader
	max     uint32
	hdr     [8]byte
	pending []byte // rewritten header bytes not handed out yet
	remain  uint32 // payload bytes still to pass through
	discard uint32 // payload bytes to drop once remain is served
}

func (m *muxCapReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		switch {
		case len(m.pending) > 0:
			n := copy(p, m.pending)
			m.pending = m.pending[n:]
			return n, nil
		case m.remain > 0:
			if uint64(len(p)) > uint64(m.remain) {
				p = p[:m.remain]
			}
			n, err := m.r.Read(p)
			m.remain -= uint32(n)
			return n, err
		case m.discard > 0:
			n, err := io.CopyN(io.Discard, m.r, int64(m.discard))
			m.discard -= uint32(n)
			if err != nil {
				return 0, err
			}
		default:
			if _, err := io.ReadFull(m.r, m.hdr[:]); err != nil {
				if err == io.ErrUnexpectedEOF {
					err = io.EOF
				}
				return 0, err
			}
			if !muxHeaderValid(m.hdr[:]) {
				return 0, errBadMuxHeader
			}
			size := binary.BigEndian.Uint32(m.hdr[4:])
			if size > m.max {
				m.discard = size - m.max
				size = m.max
				binary.BigEndian.PutUint32(m.hdr[4:], size)
			}
			m.remain = size
			m.pending = m.hdr[:]
		}
	}
}

// lineSplitter turns written bytes into lines. It keeps at most max bytes of
// the current line, so one endless line cannot grow memory.
type lineSplitter struct {
	max     int
	emit    func(string)
	buf     []byte
	dropped bool
}

func (s *lineSplitter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			s.add(p)
			break
		}
		s.add(p[:i])
		s.flush()
		p = p[i+1:]
	}
	return n, nil
}

func (s *lineSplitter) add(b []byte) {
	room := s.max - len(s.buf)
	if len(b) > room {
		b = b[:room]
		s.dropped = true
	}
	s.buf = append(s.buf, b...)
}

// flush emits the line collected so far, if any.
func (s *lineSplitter) flush() {
	if len(s.buf) == 0 && !s.dropped {
		return
	}
	line := strings.TrimRight(strings.ToValidUTF8(string(s.buf), ""), "\r")
	if s.dropped {
		line += "…"
	}
	s.dropped = false
	if cap(s.buf) > 16*1024 {
		s.buf = nil
	} else {
		s.buf = s.buf[:0]
	}
	if line != "" {
		s.emit(line)
	}
}

// containerTTY asks Docker whether the container runs with a TTY, whose log
// stream is raw text instead of multiplexed frames.
func (am *AlertManager) containerTTY(ctx context.Context, id string) (tty, known bool) {
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	insp, err := am.cli.ContainerInspect(callCtx, id, client.ContainerInspectOptions{})
	if err != nil || insp.Container.Config == nil {
		return false, false
	}
	return insp.Container.Config.Tty, true
}

// tailContainerLogs reads the live log stream for a single container and
// matches every line against the log-pattern rules that target it.
//
// A TTY container's stream is raw text; every other container's is a sequence
// of frames, demultiplexed with stdcopy behind a frame-size cap. When Docker
// cannot say which kind it is, the first bytes decide. Lines are capped too, so
// neither framing can make the tailer's memory grow without bound.
//
// The goroutine exits cleanly when:
//   - tailCtx is cancelled (Stop(), rule deletion, container stop detected)
//   - the Docker log stream returns io.EOF (container exited)
//   - any unrecoverable read error occurs
func (am *AlertManager) tailContainerLogs(tailCtx context.Context, containerID, containerName string) {
	if am.cli == nil {
		return
	}
	// Remove ourselves from the active-tailers map when we exit so that
	// syncLogTailers can spawn a replacement if the container restarts. A
	// cancelled tailer was already removed by whoever cancelled it (and the
	// entry may by now belong to its replacement); one that ended by itself
	// still owns its entry and must release its context.
	defer func() {
		if tailCtx.Err() != nil {
			return
		}
		am.tailsMu.Lock()
		if cancel := am.activeTails[containerID]; cancel != nil {
			cancel()
		}
		delete(am.activeTails, containerID)
		am.tailsMu.Unlock()
	}()

	tty, known := am.containerTTY(tailCtx, containerID)

	logResult, err := am.cli.ContainerLogs(tailCtx, containerID, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     true,
		// Tail "0" means "start from now" — we never alert on historical lines.
		Tail: "0",
	})
	if err != nil {
		// Context cancelled = clean shutdown; anything else is worth logging.
		if tailCtx.Err() == nil {
			log.Printf("[Alerts] tailContainerLogs(%s): ContainerLogs error: %v", containerName, err)
		}
		return
	}
	defer logResult.Close()

	br := bufio.NewReaderSize(logResult, 32*1024)
	if !known {
		head, _ := br.Peek(8)
		tty = !muxHeaderValid(head)
	}

	emit := func(line string) { am.evaluateLogLine(containerName, line) }
	stdout := &lineSplitter{max: maxLogLine, emit: emit}
	stderr := &lineSplitter{max: maxLogLine, emit: emit}

	var copyErr error
	if tty {
		_, copyErr = io.Copy(stdout, br)
	} else {
		_, copyErr = stdcopy.StdCopy(stdout, stderr, &muxCapReader{r: br, max: maxLogFrame})
	}
	stdout.flush()
	stderr.flush()

	if copyErr != nil && !errors.Is(copyErr, io.EOF) && !errors.Is(copyErr, io.ErrUnexpectedEOF) && tailCtx.Err() == nil {
		log.Printf("[Alerts] tailContainerLogs(%s): %v", containerName, copyErr)
	}
}
