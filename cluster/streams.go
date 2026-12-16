package cluster

import (
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"
)

// A streamSink sits between a spoke's read loop and one browser WebSocket
// (log, shell or stats stream). The read loop of a spoke is shared by every
// stream and RPC of that node, so it must never wait for a slow browser:
// frames go through a bounded queue drained by a separate writer, and a
// consumer that falls too far behind is cut off instead of stalling the node.
//
// When the sink is idle the sender waits briefly for the frame to be written,
// so a healthy consumer sees ordered, effectively synchronous delivery and the
// read loop gets natural back-pressure; only a consumer that cannot keep up
// spills into the queue.
const (
	maxQueuedFrames  = 512
	maxQueuedBytes   = 2 << 20
	sinkWriteTimeout = 10 * time.Second
)

var sinkSyncWait = 200 * time.Millisecond

var (
	errSinkClosed   = errors.New("stream closed")
	errSlowConsumer = errors.New("stream consumer too slow")
)

type sinkFrame struct {
	messageType int
	data        []byte
	done        chan struct{} // closed once written; set only on frames that found the sink idle
}

type streamSink struct {
	ws WSConn

	mu      sync.Mutex
	queue   []sinkFrame
	queued  int
	busy    bool // a writer goroutine is draining the queue
	closed  bool
	closing bool // close the connection once the queue is drained
}

func newStreamSink(ws WSConn) *streamSink { return &streamSink{ws: ws} }

// wrapSink returns ws as a sink, wrapping it unless it already is one.
func wrapSink(ws WSConn) WSConn {
	if ws == nil {
		return nil
	}
	if sink, ok := ws.(*streamSink); ok {
		return sink
	}
	return newStreamSink(ws)
}

func (s *streamSink) send(messageType int, data []byte) error {
	s.mu.Lock()
	if s.closed || s.closing {
		s.mu.Unlock()
		return errSinkClosed
	}
	if len(s.queue) >= maxQueuedFrames || s.queued+len(data) > maxQueuedBytes {
		s.mu.Unlock()
		log.Printf("[Hub] closing a browser stream: the consumer is too slow")
		s.abort()
		return errSlowConsumer
	}
	frame := sinkFrame{messageType: messageType, data: append([]byte(nil), data...)}
	idle := !s.busy
	if idle {
		frame.done = make(chan struct{})
		s.busy = true
	}
	s.queue = append(s.queue, frame)
	s.queued += len(frame.data)
	s.mu.Unlock()

	if idle {
		go s.drain()
		select {
		case <-frame.done:
		case <-time.After(sinkSyncWait):
		}
	}
	return nil
}

// drain writes queued frames until the queue is empty. Only one drain
// goroutine runs at a time, so the underlying connection has a single writer.
func (s *streamSink) drain() {
	for {
		s.mu.Lock()
		if s.closed || len(s.queue) == 0 {
			s.busy = false
			finish := s.closing && !s.closed
			s.mu.Unlock()
			if finish {
				s.abort()
			}
			return
		}
		frame := s.queue[0]
		s.queue = s.queue[1:]
		s.queued -= len(frame.data)
		s.mu.Unlock()

		err := s.write(frame)
		if frame.done != nil {
			close(frame.done)
		}
		if err != nil {
			s.abort()
		}
	}
}

func (s *streamSink) write(frame sinkFrame) error {
	if setter, ok := s.ws.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = setter.SetWriteDeadline(time.Now().Add(sinkWriteTimeout))
	}
	return s.ws.WriteMessage(frame.messageType, frame.data)
}

// abort drops anything queued and closes the underlying connection.
func (s *streamSink) abort() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.queue, s.queued = nil, 0
	s.mu.Unlock()
	_ = s.ws.Close()
}

// CloseAfterFlush closes the connection once everything queued has been written.
func (s *streamSink) CloseAfterFlush() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closing = true
	busy := s.busy
	s.mu.Unlock()
	if !busy {
		s.abort()
	}
}

// detach stops the sink accepting frames without closing the connection, which
// belongs to the handler that created it. A pending CloseAfterFlush still runs.
func (s *streamSink) detach() {
	s.mu.Lock()
	if !s.closing {
		s.closed = true
		s.queue, s.queued = nil, 0
	}
	s.mu.Unlock()
}

// ReadMessage implements WSConn; the hub never reads from a browser sink.
func (s *streamSink) ReadMessage() (int, []byte, error) { return s.ws.ReadMessage() }

// WriteMessage queues one frame for the browser.
func (s *streamSink) WriteMessage(messageType int, data []byte) error {
	return s.send(messageType, data)
}

// WriteJSON queues one JSON text frame for the browser.
func (s *streamSink) WriteJSON(v interface{}) error {
	encoded, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.send(1, encoded)
}

// Close drops anything queued and closes the connection now.
func (s *streamSink) Close() error {
	s.abort()
	return nil
}

// closeStream ends a browser stream after pending output is delivered.
func closeStream(ws WSConn) {
	if sink, ok := ws.(*streamSink); ok {
		sink.CloseAfterFlush()
		return
	}
	_ = ws.Close()
}

// releaseStream detaches a sink that is being unregistered.
func releaseStream(ws WSConn) {
	if sink, ok := ws.(*streamSink); ok {
		sink.detach()
	}
}
