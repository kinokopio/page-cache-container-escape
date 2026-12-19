//go:build linux && amd64

package injector

import _ "embed"

//go:embed assets/linux_amd64/injector.bin
var embeddedBinary []byte
