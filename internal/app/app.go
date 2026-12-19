// Package app is the composition root that wires concrete primitives, modes
// and external plugins together.
package app

import (
	"page-cache-container-escape/internal/core"
	"page-cache-container-escape/internal/modes/execmode"
	"page-cache-container-escape/internal/modes/restartmode"
	"page-cache-container-escape/internal/primitives/copyfail"
	"page-cache-container-escape/internal/primitives/dirtywrap"
)

type App struct {
	Primitives *core.PrimitiveRegistry
	Modes      *core.ModeRegistry
}

func New() *App {
	primitives := core.NewPrimitiveRegistry(
		copyfail.New(),
		dirtywrap.New(),
	)
	modes := core.NewModeRegistry(
		execmode.New(),
		restartmode.New(),
	)
	return &App{
		Primitives: primitives,
		Modes:      modes,
	}
}
