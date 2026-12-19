// Package v1alpha1 defines the versioned report and plugin API objects used by
// pcce for structured output (JSON/YAML), report rendering and future plugins.
package v1alpha1

const (
	APIVersion = "pcce/v1alpha1"

	KindEscapeReport         = "EscapeReport"
	KindPreflightReport      = "PreflightReport"
	KindProbeReport          = "ProbeReport"
	KindPrimitiveListReport  = "PrimitiveListReport"
	KindPluginListReport     = "PluginListReport"
	KindVersionReport        = "VersionReport"
	KindInjectorVerifyReport = "InjectorVerifyReport"
)

type TypeMeta struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

func NewTypeMeta(kind string) TypeMeta {
	return TypeMeta{APIVersion: APIVersion, Kind: kind}
}

// ProbeEntry is the rendered/formatted result of one primitive probe.
type ProbeEntry struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // available, unavailable, error
	Detail   string `json:"detail,omitempty"`
	Route    string `json:"route,omitempty"`
	Duration string `json:"duration,omitempty"`
	Cause    string `json:"cause,omitempty"`
	Hint     string `json:"hint,omitempty"`
	RawError string `json:"rawError,omitempty"`
}

// Step is one executed (or planned) action in an escape workflow.
type Step struct {
	Index      int            `json:"index"`
	Total      int            `json:"total"`
	Title      string         `json:"title"`
	Status     string         `json:"status"` // pending, running, succeeded, failed, skipped
	Summary    string         `json:"summary,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
	DurationMs int64          `json:"durationMs,omitempty"`
}

type EscapeSpec struct {
	Command           string       `json:"command"`
	Mode              string       `json:"mode"`
	Primitive         string       `json:"primitive"`
	PrimitiveSelected string       `json:"primitiveSelected,omitempty"`
	Target            string       `json:"target,omitempty"`
	Entrypoint        string       `json:"entrypoint,omitempty"`
	LinkerTarget      string       `json:"linkerTarget,omitempty"`
	Payload           string       `json:"payload"`
	Restore           string       `json:"restore"`
	PID               int          `json:"pid,omitempty"`
	DryRun            bool         `json:"dryRun,omitempty"`
	Probes            []ProbeEntry `json:"probes,omitempty"`
}

type EscapeStatus struct {
	State       string   `json:"state"` // armed, triggered, failed, not executed
	Steps       []Step   `json:"steps,omitempty"`
	FailedStep  int      `json:"failedStep,omitempty"`
	FailedTitle string   `json:"failedTitle,omitempty"`
	Cause       string   `json:"cause,omitempty"`
	Hint        string   `json:"hint,omitempty"`
	Next        []string `json:"next,omitempty"`
	Restore     string   `json:"restore,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	Errors      []string `json:"errors,omitempty"`
	Diagnostics []string `json:"diagnostics,omitempty"`
}

type EscapeReport struct {
	TypeMeta
	Spec   EscapeSpec   `json:"spec"`
	Status EscapeStatus `json:"status"`
}

type PreflightSpec struct {
	Command       string `json:"command"`
	Mode          string `json:"mode"` // exec, restart
	Primitive     string `json:"primitive"`
	Payload       string `json:"payload,omitempty"`
	PID           int    `json:"pid,omitempty"`
	Target        string `json:"target,omitempty"`
	RestartTarget string `json:"restartTarget,omitempty"`
	AutoRestore   bool   `json:"autoRestore"`
	DryRun        bool   `json:"dryRun,omitempty"`
}

type PreflightFact struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Detail string `json:"detail,omitempty"`
}

type PreflightStatus struct {
	Facts       []PreflightFact `json:"facts"`
	Verdict     string          `json:"verdict"` // viable, viable with warnings, not viable
	Mode        string          `json:"mode,omitempty"`
	Warnings    []string        `json:"warnings,omitempty"`
	Blockers    []string        `json:"blockers,omitempty"`
	Details     []string        `json:"details,omitempty"`
	Hint        string          `json:"hint,omitempty"`
	Probes      []ProbeEntry    `json:"probes,omitempty"`
	Diagnostics []string        `json:"diagnostics,omitempty"`
}

type PreflightReport struct {
	TypeMeta
	Spec   PreflightSpec   `json:"spec"`
	Status PreflightStatus `json:"status"`
}

type ProbeSpec struct {
	Command string `json:"command"`
	Name    string `json:"name"`
}

type ProbeStatus struct {
	Result     string       `json:"result"` // available, unavailable, error, unknown
	Selected   string       `json:"selected,omitempty"`
	Route      string       `json:"route,omitempty"`
	DurationMs int64        `json:"durationMs,omitempty"`
	Evidence   string       `json:"evidence,omitempty"`
	Cause      string       `json:"cause,omitempty"`
	Hint       string       `json:"hint,omitempty"`
	Probes     []ProbeEntry `json:"probes,omitempty"`
}

type ProbeReport struct {
	TypeMeta
	Spec   ProbeSpec   `json:"spec"`
	Status ProbeStatus `json:"status"`
}

type PrimitiveRow struct {
	Name          string   `json:"name"`
	Routes        []string `json:"routes,omitempty"`
	Requires      []string `json:"requires,omitempty"`
	Status        string   `json:"status"`
	Deterministic bool     `json:"deterministic"`
	MinChunkBytes int      `json:"minChunkBytes,omitempty"`
	MaxChunkBytes int      `json:"maxChunkBytes,omitempty"`
	Detail        string   `json:"detail,omitempty"`
}

type PrimitiveListStatus struct {
	Primitives []PrimitiveRow `json:"primitives"`
}

type PrimitiveListReport struct {
	TypeMeta
	Spec struct {
		Command string `json:"command"`
		Probed  bool   `json:"probed"`
	} `json:"spec"`
	Status PrimitiveListStatus `json:"status"`
}

type PluginRow struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type PluginListStatus struct {
	Plugins []PluginRow `json:"plugins"`
}

type PluginListReport struct {
	TypeMeta
	Spec struct {
		Command string `json:"command"`
	} `json:"spec"`
	Status PluginListStatus `json:"status"`
}

type VersionReport struct {
	TypeMeta
	Spec struct {
		Command string `json:"command"`
	} `json:"spec"`
	Status struct {
		Version   string `json:"version"`
		GitCommit string `json:"gitCommit,omitempty"`
		BuildDate string `json:"buildDate,omitempty"`
		GoVersion string `json:"goVersion"`
		Platform  string `json:"platform"`
	} `json:"status"`
}

type InjectorVariantStatus struct {
	Primitive     string   `json:"primitive"`
	Valid         bool     `json:"valid"`
	Size          int      `json:"size"`
	MarkerOffset  int      `json:"markerOffset"`
	PayloadLength uint64   `json:"payloadLength"`
	LoadSegments  int      `json:"loadSegments"`
	ELFType       string   `json:"elfType,omitempty"`
	Errors        []string `json:"errors,omitempty"`
}

type InjectorVerifyReport struct {
	TypeMeta
	Spec struct {
		Command  string `json:"command"`
		Platform string `json:"platform"`
	} `json:"spec"`
	Status struct {
		Valid    bool                    `json:"valid"`
		Variants []InjectorVariantStatus `json:"variants"`
		Errors   []string                `json:"errors,omitempty"`
	} `json:"status"`
}

// Plugin protocol objects (reserved for external structured plugins).
type PluginDescriptor struct {
	APIVersion   string   `json:"apiVersion"`
	Kind         string   `json:"kind"` // PluginDescriptor
	Name         string   `json:"name"`
	Version      string   `json:"version,omitempty"`
	Description  string   `json:"description,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type PluginRequest struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"` // PluginRequest
	Command    string         `json:"command"`
	Args       []string       `json:"args,omitempty"`
	Spec       map[string]any `json:"spec,omitempty"`
}

type PluginResponse struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"` // PluginResponse
	Success    bool   `json:"success"`
	ExitCode   int    `json:"exitCode"`
	Message    string `json:"message,omitempty"`
	Report     any    `json:"report,omitempty"`
}
