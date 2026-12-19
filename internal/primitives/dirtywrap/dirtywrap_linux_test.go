//go:build linux

package dirtywrap

import (
	"reflect"
	"testing"
)

func TestMaskCPUsAndSingleCPU(t *testing.T) {
	mask := maskSingleCPU(16, 3)
	if got := maskCPUs(mask); !reflect.DeepEqual(got, []int{3}) {
		t.Fatalf("maskCPUs(single) = %v, want [3]", got)
	}

	multi := make([]byte, 16)
	multi[0] = 0b00001010 // CPUs 1 and 3
	multi[1] = 0b00000001 // CPU 8
	if got := maskCPUs(multi); !reflect.DeepEqual(got, []int{1, 3, 8}) {
		t.Fatalf("maskCPUs(multi) = %v, want [1 3 8]", got)
	}
}

func TestMaskSingleCPUOutOfRangeIsZero(t *testing.T) {
	mask := maskSingleCPU(4, 100)
	if got := maskCPUs(mask); len(got) != 0 {
		t.Fatalf("maskCPUs(out-of-range) = %v, want empty", got)
	}
}
