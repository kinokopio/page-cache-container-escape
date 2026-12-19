//go:build !(linux && amd64)

package injector

var (
	embeddedDirtyWrap []byte
	embeddedCopyFail  []byte
)
