package proxy

// responsePipeline owns the ordered ResponseWriter stack for one
// site response and its finalisation order. The stack is built from
// the base client writer in one place:
//
//	status capture <- injector <- optional gzip <- optional error_page buffer
//
// Callers serve through the top writer and finalize once; finalize
// resolves an intercepted error_page by replaying through the same
// stack, then finishes gzip and trailer injection, and reports the
// final status and body byte count.

import (
	"bufio"
	"net"
	"net/http"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type responsePipeline struct {
	capture  *statusRecorder
	injector *injectorWriter
	gzip     *gzipResponseWriter
	errBuf   *errorBufferWriter
	top      http.ResponseWriter
	vars     *varContext
	out      *requestOutcome
	eff      *compiledOptions
}

func newResponsePipeline(w http.ResponseWriter, r *http.Request, eff *compiledOptions, vars *varContext, out *requestOutcome) *responsePipeline {
	p := &responsePipeline{vars: vars, out: out, eff: eff}
	p.capture = &statusRecorder{ResponseWriter: w}
	p.injector = &injectorWriter{ResponseWriter: p.capture, eff: eff, vars: vars, out: out}
	p.top = p.injector
	if eff.opts.Gzip != nil && eff.opts.Gzip.Enabled {
		p.gzip = newGzipWriter(p.top, eff, vars, out, r)
		p.top = p.gzip
	}
	if len(eff.errorPages) > 0 {
		interceptErrors := boolVal(eff.proxyOptions().InterceptErrors, false)
		p.errBuf = newErrorBufferWriter(p.top, func(status int) bool {
			if _, ok := eff.errorPages[status]; !ok {
				return false
			}
			// Upstream error statuses are only intercepted with
			// proxy_intercept_errors; YingShield-generated errors
			// always are.
			return !out.fromUpstream || interceptErrors
		})
		p.top = p.errBuf
	}
	return p
}

// Writer returns the top of the stack (error_page buffer when
// present, otherwise gzip, injector or capture).
func (p *responsePipeline) Writer() http.ResponseWriter { return p.top }

// serve runs fn with the stack's top writer.
func (p *responsePipeline) serve(fn func(http.ResponseWriter)) { fn(p.top) }

// finalize replays one intercepted error_page through the pipeline,
// finishes gzip and trailers, and returns the recorded final status
// and body bytes.
func (p *responsePipeline) finalize(replay func(w http.ResponseWriter, page core.ErrorPage, originalStatus int)) (int, int64) {
	if p.errBuf != nil && p.errBuf.buffered() {
		page := p.eff.errorPages[p.errBuf.status]
		originalStatus := p.errBuf.status
		p.errBuf.reset()
		p.out.fromUpstream = false
		replay(p.top, page, originalStatus)
		if p.errBuf.buffered() {
			// The error page itself produced an interceptable
			// status; commit it as-is (one level, like nginx).
			p.errBuf.commit()
		}
	}
	if p.gzip != nil {
		p.gzip.finish()
	}
	p.injector.setTrailers()
	return p.capture.Status(), p.capture.Bytes()
}

// Shared optional-interface forwarding used by the response
// decorators so wrapping never downgrades the data plane:
// http.ResponseController reaches Flush/Hijack through Unwrap.
func flushResponseWriter(w http.ResponseWriter) {
	_ = http.NewResponseController(w).Flush()
}

func hijackResponseWriter(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w).Hijack()
}

// discardWriter is the base writer for background cache refreshes:
// headers and status are accepted, the body is discarded.
type discardWriter struct {
	header http.Header
	status int
}

func newDiscardWriter() *discardWriter { return &discardWriter{header: make(http.Header)} }

func (d *discardWriter) Header() http.Header         { return d.header }
func (d *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardWriter) WriteHeader(status int)      { d.status = status }
func (d *discardWriter) Flush()                      {}

// statusOverrideWriter forces the first final status for an
// error_page redispatch while forwarding to the pipeline stack.
type statusOverrideWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusOverrideWriter) WriteHeader(status int) {
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(w.status)
}

func (w *statusOverrideWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusOverrideWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	flushResponseWriter(w.ResponseWriter)
}

func (w *statusOverrideWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
