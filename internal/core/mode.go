package core

import (
	"context"
	"fmt"
	"sync"
	"time"

	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

type EscapeRequest struct {
	Mode          string
	Primitive     string
	Command       string
	Target        string
	PID           int
	RestartTarget string
	AutoRestore   bool
	Timeout       time.Duration
	DryRun        bool
	ViaLinker     bool
}

// Mode is the escape-strategy SPI. Adding a new escape mode means implementing
// this interface and registering it in internal/app/builtins.go.
type Mode interface {
	Name() string
	Summary() string
	Execute(ctx context.Context, req EscapeRequest, primitives *PrimitiveRegistry) (*pccev1alpha1.EscapeReport, error)
}

type ModeRegistry struct {
	mu     sync.RWMutex
	order  []Mode
	byName map[string]Mode
}

func NewModeRegistry(modes ...Mode) *ModeRegistry {
	r := &ModeRegistry{byName: map[string]Mode{}}
	for _, m := range modes {
		r.Register(m)
	}
	return r
}

func (r *ModeRegistry) Register(m Mode) {
	if m == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.byName[m.Name()]; !exists {
		r.order = append(r.order, m)
	}
	r.byName[m.Name()] = m
}

func (r *ModeRegistry) Get(name string) (Mode, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.byName[name]
	return m, ok
}

func (r *ModeRegistry) All() []Mode {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Mode, len(r.order))
	copy(out, r.order)
	return out
}

func (r *ModeRegistry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.order))
	for _, m := range r.order {
		names = append(names, m.Name())
	}
	return names
}

func (r *ModeRegistry) String() string {
	return fmt.Sprintf("modes%v", r.Names())
}
