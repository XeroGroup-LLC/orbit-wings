// Package bandwidth caps the network traffic of server migrations on this node.
//
// One limiter is shared by every migration transfer on the node, incoming and
// outgoing alike: the panel-to-panel archive stream (both ends), pull-from file
// copies and SFTP/FTP imports. The panel sends its configured cap with every
// request that starts one of them, so the node always follows the panel's
// current setting.
package bandwidth

import (
	"context"
	"io"
	"sync/atomic"

	"golang.org/x/time/rate"
)

// burst is the most bytes taken from the limiter at once; reads and writes are
// split into pieces of at most this size.
const burst = 1 << 20

var (
	limiter = rate.NewLimiter(rate.Inf, burst)
	current atomic.Int64
)

// SetMbps sets the node-wide cap in megabits per second. Zero or less removes
// the cap.
func SetMbps(mbps int64) {
	if mbps <= 0 {
		if current.Swap(0) != 0 {
			limiter.SetLimit(rate.Inf)
		}
		return
	}
	if current.Swap(mbps) != mbps {
		limiter.SetLimit(rate.Limit(float64(mbps) * 1_000_000 / 8))
	}
}

// Mbps returns the cap currently in force; zero means unlimited.
func Mbps() int64 {
	return current.Load()
}

type reader struct {
	ctx context.Context
	r   io.Reader
}

// Reader wraps r so that what is read from it counts against the cap.
func Reader(ctx context.Context, r io.Reader) io.Reader {
	return &reader{ctx: ctx, r: r}
}

func (l *reader) Read(p []byte) (int, error) {
	if len(p) > burst {
		p = p[:burst]
	}
	n, err := l.r.Read(p)
	if n > 0 {
		if werr := limiter.WaitN(l.ctx, n); werr != nil {
			return n, werr
		}
	}
	return n, err
}

type writer struct {
	ctx context.Context
	w   io.Writer
}

// Writer wraps w so that what is written to it counts against the cap.
func Writer(ctx context.Context, w io.Writer) io.Writer {
	return &writer{ctx: ctx, w: w}
}

func (l *writer) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > burst {
			chunk = chunk[:burst]
		}
		if err := limiter.WaitN(l.ctx, len(chunk)); err != nil {
			return written, err
		}
		n, err := l.w.Write(chunk)
		written += n
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}
