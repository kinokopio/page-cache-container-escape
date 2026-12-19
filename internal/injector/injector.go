// Package injector embeds and verifies the freestanding C injector used by
// restart mode.
package injector

import (
	"bytes"
	"debug/elf"
	"fmt"
	"runtime"
)

const (
	PayloadMarker = "PAGE_CACHE_INJECTOR_PAYLOAD_MARKER_V01"
	MaxPayload    = 4096
)

func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

func Supported() bool { return len(embeddedBinary) > 0 }

// Binary returns the embedded injector image.
func Binary() []byte { return embeddedBinary }

// Patch writes payload into a copy of the injector image and sets the length
// field following the payload marker.
func Patch(payload []byte) ([]byte, error) {
	if len(embeddedBinary) == 0 {
		return nil, fmt.Errorf("injector binary is not available for %s", Platform())
	}
	if len(payload) == 0 || len(payload) > MaxPayload {
		return nil, fmt.Errorf("payload length %d out of range", len(payload))
	}
	marker := []byte(PayloadMarker)
	offset := bytes.Index(embeddedBinary, marker)
	if offset < 0 {
		return nil, fmt.Errorf("payload marker not found in injector binary")
	}
	lenOff := offset + len(marker)
	bufOff := lenOff + 8
	if bufOff+MaxPayload > len(embeddedBinary) {
		return nil, fmt.Errorf("injector payload area is truncated")
	}

	patched := bytes.Clone(embeddedBinary)
	for i := range 8 {
		patched[lenOff+i] = byte(uint64(len(payload)) >> (8 * i))
	}
	copy(patched[bufOff:], make([]byte, MaxPayload))
	copy(patched[bufOff:], payload)
	return patched, nil
}

type VerifyResult struct {
	Valid         bool
	Size          int
	MarkerOffset  int
	PayloadLength uint64
	LoadSegments  int
	ELFType       string
	Errors        []string
}

// Verify checks the embedded injector artifact invariants.
func Verify() *VerifyResult {
	res := &VerifyResult{Size: len(embeddedBinary), MarkerOffset: -1}
	if len(embeddedBinary) == 0 {
		res.Errors = append(res.Errors, fmt.Sprintf("injector binary missing for %s", Platform()))
		return res
	}
	marker := []byte(PayloadMarker)
	offset := bytes.Index(embeddedBinary, marker)
	if offset < 0 {
		res.Errors = append(res.Errors, "payload marker not found")
	} else {
		res.MarkerOffset = offset
		lenOff := offset + len(marker)
		if lenOff+8 > len(embeddedBinary) {
			res.Errors = append(res.Errors, "payload length field is truncated")
		} else {
			for i := range 8 {
				res.PayloadLength |= uint64(embeddedBinary[lenOff+i]) << (8 * i)
			}
			if res.PayloadLength != 0 {
				res.Errors = append(res.Errors, fmt.Sprintf("payload length is %d, expected 0", res.PayloadLength))
			}
		}
	}

	f, err := elf.NewFile(bytes.NewReader(embeddedBinary))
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
