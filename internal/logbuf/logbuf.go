// Package logbuf keeps the most recent log lines in memory for the user
// interface while everything is written to standard output.
package logbuf

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

type Entry struct {
	Time    time.Time      `json:"time"`
	Level   string         `json:"level"`
	Message string         `json:"message"`
	Attrs   map[string]any `json:"attrs,omitempty"`
}

type Buffer struct {
	mu    sync.Mutex
	ring  []Entry
	next  int
	count int
}

func New(size int) *Buffer { return &Buffer{ring: make([]Entry, size)} }

func (b *Buffer) add(e Entry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ring[b.next] = e
	b.next = (b.next + 1) % len(b.ring)
	b.count = min(b.count+1, len(b.ring))
}

// Recent returns the buffered entries, newest first.
func (b *Buffer) Recent() []Entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Entry, 0, b.count)
	for i := 1; i <= b.count; i++ {
		out = append(out, b.ring[(b.next-i+len(b.ring))%len(b.ring)])
	}
	return out
}

type handler struct {
	slog.Handler
	buf   *Buffer
	attrs []slog.Attr
}

// Wrap returns a handler that copies each record into the buffer.
func (b *Buffer) Wrap(h slog.Handler) slog.Handler { return &handler{Handler: h, buf: b} }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	e := Entry{Time: r.Time.UTC(), Level: r.Level.String(), Message: r.Message, Attrs: map[string]any{}}
	collect := func(a slog.Attr) bool { e.Attrs[a.Key] = a.Value.String(); return true }
	for _, a := range h.attrs {
		collect(a)
	}
	r.Attrs(collect)
	h.buf.add(e)
	return h.Handler.Handle(ctx, r)
}

func (h *handler) WithAttrs(a []slog.Attr) slog.Handler {
	return &handler{Handler: h.Handler.WithAttrs(a), buf: h.buf, attrs: append(append([]slog.Attr{}, h.attrs...), a...)}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{Handler: h.Handler.WithGroup(name), buf: h.buf, attrs: h.attrs}
}
