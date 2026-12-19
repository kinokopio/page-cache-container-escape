//go:build linux && amd64

package injector

import _ "embed"

//go:embed assets/linux_amd64/injector_dirtywrap.bin
var embeddedDirtyWrap []byte

//go:embed assets/linux_amd64/injector_copyfail.bin
var embeddedCopyFail []byte
