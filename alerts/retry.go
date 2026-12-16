package alerts

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"time"
)

// Delivery retry policy: up to retryAttempts tries with retryDelays between
// them. Only failures that can pass on their own are retried (server faults,
// rate limits, timeouts, dropped connections); a rejected request or a blocked
// URL would fail the same way again.
var (
	retryAttempts = 3
	retryDelays   = []time.Duration{2 * time.Second, 6 * time.Second}

	// sleepFn waits for d, returning false if ctx ended first. Tests replace it
	// so the backoff can be observed without waiting.
	sleepFn = func(ctx context.Context, d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-ctx.Done():
			return false
		}
	}
	nowFn = time.Now
)

// sendOutcome is the result of one target's delivery attempts.
type sendOutcome struct {
	Attempts    int
	Err         error
	DeliveredAt time.Time
}

// sendWithRetry runs send until it succeeds, fails permanently (transient says
// no; nil means isTransient), runs out of attempts, or ctx ends during the wait
// between attempts.
func sendWithRetry(ctx context.Context, send func() error, transient func(error) bool) sendOutcome {
	if ctx == nil {
		ctx = context.Background()
	}
	if transient == nil {
		transient = isTransient
	}
	var out sendOutcome
	for attempt := 1; attempt <= retryAttempts; attempt++ {
		out.Attempts = attempt
		out.Err = send()
		if out.Err == nil {
			out.DeliveredAt = nowFn()
			return out
		}
		if attempt == retryAttempts || !transient(out.Err) {
			return out
		}
		delay := retryDelays[len(retryDelays)-1]
		if attempt-1 < len(retryDelays) {
			delay = retryDelays[attempt-1]
		}
		if !sleepFn(ctx, delay) {
			return out
		}
	}
	return out
}

// isTransientSMTP reports whether a mail failure is a temporary refusal (a 4xx
// reply such as greylisting). Connection failures are not retried: they point
// at a wrong host or a mail server that is down, not at a passing hiccup.
func isTransientSMTP(err error) bool {
	var smtpErr *textproto.Error
	return errors.As(err, &smtpErr) && smtpErr.Code >= 400 && smtpErr.Code < 500
}

// isTransient reports whether retrying err may help.
func isTransient(err error) bool {
	if err == nil {
		return false
	}
	var status *httpStatusError
	if errors.As(err, &status) {
		return status.Code >= 500 || status.Code == http.StatusTooManyRequests || status.Code == http.StatusRequestTimeout
	}
	var smtpErr *textproto.Error
	if errors.As(err, &smtpErr) {
		return smtpErr.Code >= 400 && smtpErr.Code < 500
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var dnsErr *net.DNSError
		return !(errors.As(err, &dnsErr) && dnsErr.IsNotFound)
	}
	return false
}
