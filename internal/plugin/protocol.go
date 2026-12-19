package plugin

import pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"

// ProtocolVersion is the reserved structured plugin API version.
const ProtocolVersion = pccev1alpha1.APIVersion

func NewDescriptor(name, version, description string, capabilities []string) *pccev1alpha1.PluginDescriptor {
	return &pccev1alpha1.PluginDescriptor{
		APIVersion:   ProtocolVersion,
		Kind:         "PluginDescriptor",
		Name:         name,
		Version:      version,
		Description:  description,
		Capabilities: capabilities,
	}
}

func NewRequest(command string, args []string, spec map[string]any) *pccev1alpha1.PluginRequest {
	return &pccev1alpha1.PluginRequest{
		APIVersion: ProtocolVersion,
		Kind:       "PluginRequest",
		Command:    command,
		Args:       args,
		Spec:       spec,
	}
}

func NewResponse(success bool, exitCode int, message string, report any) *pccev1alpha1.PluginResponse {
	return &pccev1alpha1.PluginResponse{
		APIVersion: ProtocolVersion,
		Kind:       "PluginResponse",
		Success:    success,
		ExitCode:   exitCode,
		Message:    message,
		Report:     report,
	}
}
