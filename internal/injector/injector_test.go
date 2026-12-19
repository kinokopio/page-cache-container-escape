//go:build linux && amd64

package injector

import (
	"bytes"
	"testing"
)

func TestPatchWritesPayloadLengthAndBytes(t *testing.T) {
	if !Supported() {
		t.Skip("injector binary not embedded")
	}
	payload := []byte("#!/bin/sh\necho ok\n")
	for _, primitive := range []string{PrimitiveDirtyWrap, PrimitiveCopyFail} {
		patched, err := PatchForPrimitive(primitive, payload)
		if err != nil {
			t.Fatalf("PatchForPrimitive(%s) returned error: %v", primitive, err)
		}
		checkPatched(t, patched, payload)
	}
}

func checkPatched(t *testing.T, patched, payload []byte) {
	t.Helper()

	marker := []byte(PayloadMarker)
	offset := bytes.Index(patched, marker)
	if offset < 0 {
		t.Fatalf("payload marker not found")
	}
	lenOff := offset + len(marker)
	bufOff := lenOff + 8

	var gotLen uint64
	for i := range 8 {
		gotLen |= uint64(patched[lenOff+i]) << (8 * i)
	}
	if gotLen != uint64(len(payload)) {
		t.Fatalf("payload length = %d, want %d", gotLen, len(payload))
	}
	if !bytes.Equal(patched[bufOff:bufOff+len(payload)], payload) {
		t.Fatalf("payload bytes were not copied into injector")
	}
}

func TestPatchRejectsOversizedPayload(t *testing.T) {
	if !Supported() {
		t.Skip("injector binary not embedded")
	}
	_, err := Patch(bytes.Repeat([]byte("A"), MaxPayload+1))
	if err == nil {
		t.Fatalf("expected oversized payload error")
	}
}

func TestEmbeddedInjectorVerifies(t *testing.T) {
	if !Supported() {
		t.Skip("injector binary not embedded")
	}
	res := VerifyAll()
	if !res.Valid {
		t.Fatalf("embedded injector failed verification: %v", res.Errors)
	}
	if len(res.Variants) != 2 {
		t.Fatalf("variants = %d, want 2", len(res.Variants))
	}
	for _, v := range res.Variants {
		if v.LoadSegments != 1 {
			t.Fatalf("%s LOAD segments = %d, want 1", v.Primitive, v.LoadSegments)
		}
		if v.PayloadLength != 0 {
			t.Fatalf("%s payload length = %d, want 0", v.Primitive, v.PayloadLength)
		}
	}
}
