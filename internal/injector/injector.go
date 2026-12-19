// Package injector embeds and verifies the freestanding C injector variants
// used by restart and loader-assisted exec modes.
package injector

import (
	"bytes"
	"debug/elf"
	"fmt"
	"runtime"
	"strings"
)

const (
	PayloadMarker = "PAGE_CACHE_INJECTOR_PAYLOAD_MARKER_V01"
	MaxPayload    = 1024

	PrimitiveDirtyWrap = "dirtywrap"
	PrimitiveCopyFail  = "copyfail"
)

func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

func variantBinary(primitive string) []byte {
	switch strings.ToLower(strings.TrimSpace(primitive)) {
	case PrimitiveCopyFail:
		return embeddedCopyFail
	case PrimitiveDirtyWrap, "":
		return embeddedDirtyWrap
	default:
		return nil
	}
}

func BinaryForPrimitive(primitive string) []byte { return variantBinary(primitive) }

// Binary returns the default DirtyWrap injector image.
func Binary() []byte { return embeddedDirtyWrap }

func BinarySizeForPrimitive(primitive string) int { return len(variantBinary(primitive)) }

func MaxBinarySize() int {
	if len(embeddedDirtyWrap) > len(embeddedCopyFail) {
		return len(embeddedDirtyWrap)
	}
	return len(embeddedCopyFail)
}

func Supported() bool { return len(embeddedDirtyWrap) > 0 && len(embeddedCopyFail) > 0 }

// Patch writes payload into a copy of the default DirtyWrap injector image.
func Patch(payload []byte) ([]byte, error) {
	return PatchForPrimitive(PrimitiveDirtyWrap, payload)
}

// PatchForPrimitive writes payload into a copy of the injector image matching
// the selected page-cache write primitive and sets its length field.
func PatchForPrimitive(primitive string, payload []byte) ([]byte, error) {
	base := variantBinary(primitive)
	if len(base) == 0 {
		return nil, fmt.Errorf("injector binary is not available for %s (%s)", Platform(), primitive)
	}
	if len(payload) == 0 || len(payload) > MaxPayload {
		return nil, fmt.Errorf("payload length %d out of range", len(payload))
	}
	marker := []byte(PayloadMarker)
	offset := bytes.Index(base, marker)
	if offset < 0 {
		return nil, fmt.Errorf("payload marker not found in injector binary")
	}
	lenOff := offset + len(marker)
	bufOff := lenOff + 8
	if bufOff+MaxPayload > len(base) {
		return nil, fmt.Errorf("injector payload area is truncated")
	}

	patched := bytes.Clone(base)
	for i := range 8 {
		patched[lenOff+i] = byte(uint64(len(payload)) >> (8 * i))
	}
	copy(patched[bufOff:], make([]byte, MaxPayload))
	copy(patched[bufOff:], payload)
	return patched, nil
}

type VariantVerifyResult struct {
	Primitive     string
	Valid         bool
	Size          int
	MarkerOffset  int
	PayloadLength uint64
	LoadSegments  int
	ELFType       string
	Errors        []string
}

type VerifyResult struct {
	Valid    bool
	Variants []VariantVerifyResult
	Errors   []string
}

// VerifyAll checks every embedded injector variant.
func VerifyAll() *VerifyResult {
	res := &VerifyResult{}
	for _, primitive := range []string{PrimitiveDirtyWrap, PrimitiveCopyFail} {
		v := verifyVariant(primitive, variantBinary(primitive))
		res.Variants = append(res.Variants, v)
		if !v.Valid {
			res.Valid = false
			for _, e := range v.Errors {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %s", primitive, e))
			}
		}
	}
	res.Valid = len(res.Errors) == 0
	return res
}

// Verify is kept for callers that only need the aggregate result.
func Verify() *VerifyResult { return VerifyAll() }

func verifyVariant(primitive string, binary []byte) VariantVerifyResult {
	res := VariantVerifyResult{Primitive: primitive, Size: len(binary), MarkerOffset: -1}
	if len(binary) == 0 {
		res.Errors = append(res.Errors, fmt.Sprintf("injector binary missing for %s", Platform()))
		return res
	}
	marker := []byte(PayloadMarker)
	offset := bytes.Index(binary, marker)
	if offset < 0 {
		res.Errors = append(res.Errors, "payload marker not found")
	} else {
		res.MarkerOffset = offset
		lenOff := offset + len(marker)
		if lenOff+8 > len(binary) {
			res.Errors = append(res.Errors, "payload length field is truncated")
		} else {
			for i := range 8 {
				res.PayloadLength |= uint64(binary[lenOff+i]) << (8 * i)
			}
			if res.PayloadLength != 0 {
				res.Errors = append(res.Errors, fmt.Sprintf("payload length is %d, expected 0", res.PayloadLength))
			}
		}
	}

	f, err := elf.NewFile(bytes.NewReader(binary))
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("parse ELF: %v", err))
	} else {
		defer f.Close()
		res.ELFType = f.Type.String()
		for _, prog := range f.Progs {
			if prog.Type == elf.PT_LOAD {
				res.LoadSegments++
			}
		}
		if res.LoadSegments != 1 {
			res.Errors = append(res.Errors, fmt.Sprintf("expected 1 LOAD segment, got %d", res.LoadSegments))
		}
	}
	res.Valid = len(res.Errors) == 0
	return res
}
