package proxy

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"

	"github.com/mc-yzy15/YingShield/internal/core"
)

// PostResponseFunc receives one completed request: the same
// core.RequestContext the inspection pipeline saw, the final status
// written to the client, and the response body bytes written
// (-1 when unmeasured, i.e. the connection was hijacked and the
// tunnel traffic bypassed the recorder). It exists so post-response
// analysis (e.g. pentest chain scoring in internal/aidefense, which
// this package deliberately does not import) can learn from what
// actually happened, including WAF-generated responses.
//
// The hook runs on the data plane after the response is complete,
// exactly once per request that reached routing (a known host);
// requests rejected before a RequestContext exists — malformed
// request line, CONNECT, duplicate singleton headers, unknown host —
// are not reported. Implementations must be safe for concurrent
// use, must not retain rc, and should be cheap. A panicking hook is
// recovered and logged; it never affects the response.
type PostResponseFunc func(rc *core.RequestContext, status int, responseBytes int64)

// WithPostResponse installs the post-response hook. A nil fn (or no
// option at all) disables reporting entirely: the ResponseWriter is
// then not wrapped, so the data plane behaves exactly as before.
func WithPostResponse(fn PostResponseFunc) Option {
	return func(h *Handler) { h.postResponse = fn }
}

// reportPostResponse invokes the hook for one completed request. It
// is deferred right after rc is built and w is wrapped, so every
// exit path from that point — proxied, blocked, challenged,
// rate-limited, body-read failures (408/503/400), bad gateway —
// reports exactly once. The recover only guards the hook itself:
// this function runs from a deferred call, and a recover in a
// function invoked by a deferred call does not stop a panic that
// was already unwinding through ServeHTTP.
func (h *Handler) reportPostResponse(rc *core.RequestContext, rec *statusRecorder) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("yingshield: post-response hook panicked",
				"request_id", rc.ID, "host", rc.Host, "panic", p)
		}
	}()
	h.postResponse(rc, rec.Status(), rec.Bytes())
}

// statusRecorder wraps the client ResponseWriter and records the
// final status and body bytes written, mirroring net/http server
// semantics: the first non-1xx WriteHeader wins (101 is final,
// other 1xx are informational and do not commit the response), and
// Write, Flush or ReadFrom before any WriteHeader imply 200. If the
// handler writes nothing at all, net/http answers an implicit 200
// with an empty body, so Status reports 200.
//
// Optional interfaces are forwarded so wrapping never downgrades
// the data plane: Flush (SSE/streaming), Hijack (WebSocket
// upgrades), Push and ReadFrom delegate to the underlying writer
// when it supports them, and Unwrap lets http.ResponseController
// reach features such as read/write deadlines and full-duplex.
type statusRecorder struct {
	http.ResponseWriter
	status      int // final status recorded; 0 until committed
	bytes       int64
	wroteHeader bool
	hijacked    bool
}

// Status returns the final status written to the client. A hijacked
// connection with no recorded status was answered raw on the
// socket — in this data plane that is a 101 upgrade — so 101 is
// reported rather than fabricating a 200.
func (r *statusRecorder) Status() int {
	if r.status != 0 {
		return r.status
	}
	if r.hijacked {
		return http.StatusSwitchingProtocols
	}
	return http.StatusOK
}

// Bytes returns body bytes written through the recorder, or -1
// when the connection was hijacked and the actual traffic was
// unmeasured. Bytes are counted as written by the handler/upstream
// copy; for HEAD requests net/http suppresses the body on the wire
// but the count still reflects the would-be body, like
// Content-Length.
func (r *statusRecorder) Bytes() int64 {
	if r.hijacked {
		return -1
	}
	return r.bytes
}

func (r *statusRecorder) WriteHeader(status int) {
	// Record only a plausible final status, exactly once. Anything
	// else (informational 1xx, duplicates, writes after hijack) is
	// forwarded untouched so the underlying writer keeps its own
	// semantics — including panicking on an invalid code, which
	// must not leave a fabricated status recorded.
	final := status == http.StatusSwitchingProtocols ||
		(status >= 200 && status <= 999)
	if final && !r.hijacked && !r.wroteHeader {
		r.status = status
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader && !r.hijacked {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += int64(n)
	return n, err
}

// Flush commits an implicit 200 like net/http, then flushes the
// underlying writer if it can.
func (r *statusRecorder) Flush() {
	if !r.wroteHeader && !r.hijacked {
		r.WriteHeader(http.StatusOK)
	}
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack delegates to the underlying writer. From a successful
// hijack on, traffic bypasses the recorder: Bytes reports -1.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	conn, rw, err := hj.Hijack()
	if err == nil {
		r.hijacked = true
	}
	return conn, rw, err
}

// Push delegates HTTP/2 server push when the underlying writer
// supports it.
func (r *statusRecorder) Push(target string, opts *http.PushOptions) error {
	if p, ok := r.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// ReadFrom preserves the underlying writer's fast path when it has
// one, counting the bytes it reports; otherwise it copies through
// Write (which counts) with the ReaderFrom interface hidden so
// io.Copy cannot recurse into this method.
func (r *statusRecorder) ReadFrom(src io.Reader) (int64, error) {
	if !r.wroteHeader && !r.hijacked {
		r.WriteHeader(http.StatusOK)
	}
	if rf, ok := r.ResponseWriter.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(src)
		r.bytes += n
		return n, err
	}
	return io.Copy(struct{ io.Writer }{r}, src)
}

// Unwrap exposes the underlying writer to http.ResponseController.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
