package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestCatalog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "postgres.mo")
	for _, order := range []binary.ByteOrder{binary.BigEndian, binary.LittleEndian} {
		data := make([]byte, 36)
		for i, n := range []uint32{0x950412de, 0, 1, 20, 28, 5, 36, 6, 41} {
			order.PutUint32(data[4*i:], n)
		}
		data = append(data, "ERRORERREUR"...)
		for _, n := range []int{0, 20, 46, len(data)} {
			if err := os.WriteFile(path, data[:n], 0600); err != nil {
				t.Fatal(err)
			}
			m, err := readMO(path)
			if n < len(data) {
				if err == nil {
					t.Fatalf("accepted %d bytes", n)
				}
				continue
			}
			if err != nil || m["ERROR"] != "ERREUR" {
				t.Fatal(m, err)
			}
		}
	}
	out := filepath.Join(t.TempDir(), "translations.go")
	generate([]string{path}, "postgres-18.mo", out)
	data, err := os.ReadFile(out)
	if err != nil || !bytes.Contains(data, []byte(`"ERREUR"`)) {
		t.Fatal("missing translation", err)
	}
}
