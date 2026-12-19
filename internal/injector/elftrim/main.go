// Command elftrim removes trailing section headers/tables from a linked ELF
// image. The kernel only needs the ELF header, program headers and LOAD
// segments to map an interpreter, so dropping section metadata reduces the
// number of page-cache bytes the injector must write.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
)

func main() {
	inPath := flag.String("in", "", "input ELF path")
	outPath := flag.String("out", "", "output trimmed ELF path")
	flag.Parse()
	if *inPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "usage: elftrim -in INPUT -out OUTPUT")
		os.Exit(2)
	}
	data, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "elftrim: read: %v\n", err)
		os.Exit(1)
	}
	trimmed, err := trim(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "elftrim: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, trimmed, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "elftrim: write: %v\n", err)
		os.Exit(1)
	}
}

func trim(data []byte) ([]byte, error) {
	if len(data) < 64 {
		return nil, fmt.Errorf("file too short")
	}
	if data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return nil, fmt.Errorf("not an ELF file")
	}
	if data[4] != 2 || data[5] != 1 {
		return nil, fmt.Errorf("expected ELF64 little-endian")
	}
	phoff := binary.LittleEndian.Uint64(data[32:40])
	phentsize := uint64(binary.LittleEndian.Uint16(data[54:56]))
	phnum := uint64(binary.LittleEndian.Uint16(data[56:58]))
	if phentsize < 56 || phoff+phentsize*phnum > uint64(len(data)) {
		return nil, fmt.Errorf("invalid program header table")
	}
	end := uint64(64)
	if phoff+phentsize*phnum > end {
		end = phoff + phentsize*phnum
	}
	for i := uint64(0); i < phnum; i++ {
		off := phoff + i*phentsize
		pOffset := binary.LittleEndian.Uint64(data[off+8 : off+16])
		pFilesz := binary.LittleEndian.Uint64(data[off+32 : off+40])
		if pFilesz == 0 {
			continue
		}
		if pOffset+pFilesz > uint64(len(data)) {
			return nil, fmt.Errorf("program header %d extends past EOF", i)
		}
		if pOffset+pFilesz > end {
			end = pOffset + pFilesz
		}
	}
	out := append([]byte(nil), data[:end]...)
	// Drop section header table metadata.
	for i := 40; i < 48; i++ {
		out[i] = 0
	}
	for i := 58; i < 64; i++ {
		out[i] = 0
	}
	return out, nil
}
