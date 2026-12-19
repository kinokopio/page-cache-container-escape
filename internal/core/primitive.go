package core

import (
	"context"
	"fmt"
	"sync"
	"time"
)

type Capabilities struct {
	Deterministic bool     `json:"deterministic"`
	Routes        []string `json:"routes,omitempty"`
	Requires      []string `json:"requires,omitempty"`
	MinChunkSize  int      `json:"minChunkSize,omitempty"`
	MaxChunkSize  int      `json:"maxChunkSize,omitempty"`
}

type ProbeResult struct {
	Name     string
	Status   string // available, unavailable, error
	Route    string
	Duration time.Duration
	Evidence string
	Cause    string
	Hint     string
	RawError string
}

type WriteTarget struct {
	Path string
	Size int64
}

type WriteSession interface {
	WriteAt(ctx context.Context, offset int64, data []byte) error
	Close() error
}

// Primitive is the pluggable page-cache write backend SPI.
type Primitive interface {
	Name() string
	Capabilities() Capabilities
	Probe(ctx context.Context) (*ProbeResult, error)
	OpenWrite(ctx context.Context, target WriteTarget) (WriteSession, error)
}

// PrimitiveRegistry holds built-in and future plugin-provided primitives in a
// deterministic registration order.
type PrimitiveRegistry struct {
	mu     sync.RWMutex
	order  []Primitive
	byName map[string]Primitive
}

func NewPrimitiveRegistry(primitives ...Primitive) *PrimitiveRegistry {
	r := &PrimitiveRegistry{byName: map[string]Primitive{}}
	for _, p := range primitives {
		r.Register(p)
	}
	return r
}

func (r *PrimitiveRegistry) Register(p Primitive) {
	if p == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.byName[p.Name()]; !exists {
		r.order = append(r.order, p)
	}
	r.byName[p.Name()] = p
}

func (r *PrimitiveRegistry) Get(name string) (Primitive, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.byName[name]
	return p, ok
}

func (r *PrimitiveRegistry) All() []Primitive {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Primitive, len(r.order))
	copy(out, r.order)
	return out
}

func (r *PrimitiveRegistry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.order))
	for _, p := range r.order {
		names = append(names, p.Name())
	}
	return names
}

func (r *PrimitiveRegistry) String() string {
	return fmt.Sprintf("primitives%v", r.Names())
}
