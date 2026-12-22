// Copyright 2026 fatedier, fatedier@gmail.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package crypto

import (
	"bytes"
	"io"
	"testing"
)

func benchCryptoSizes(b *testing.B, run func(*testing.B, []byte)) {
	for _, size := range []struct {
		name string
		n    int
	}{
		{"128B", 128},
		{"1KiB", 1 << 10},
		{"32KiB", 32 << 10},
		{"128KiB", 128 << 10},
	} {
		b.Run(size.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size.n))
			run(b, make([]byte, size.n))
		})
	}
}

func BenchmarkWriterWrite(b *testing.B) {
	benchCryptoSizes(b, func(b *testing.B, p []byte) {
		w, err := NewWriter(io.Discard, []byte("benchmark"))
		if err != nil {
			b.Fatal(err)
		}
		// Send the IV and warm up a normal payload write before timing.
		for range 2 {
			if n, err := w.Write(p); n != len(p) || err != nil {
				b.Fatalf("wrote %d bytes, error %v", n, err)
			}
		}
		for b.Loop() {
			if n, err := w.Write(p); n != len(p) || err != nil {
				b.Fatalf("wrote %d bytes, error %v", n, err)
			}
		}
	})
}

// Include construction and IV generation for each new stream.
func BenchmarkWriterFirstWrite(b *testing.B) {
	key := []byte("benchmark")
	benchCryptoSizes(b, func(b *testing.B, p []byte) {
		for b.Loop() {
			w, err := NewWriter(io.Discard, key)
			if err != nil {
				b.Fatal(err)
			}
			if n, err := w.Write(p); n != len(p) || err != nil {
				b.Fatalf("wrote %d bytes, error %v", n, err)
			}
		}
	})
}

func BenchmarkReaderRead(b *testing.B) {
	key := []byte("benchmark")
	benchCryptoSizes(b, func(b *testing.B, p []byte) {
		wire, err := Encode(p, key)
		if err != nil {
			b.Fatal(err)
		}
		src := bytes.NewReader(wire)
		r := NewReader(src, key)
		if _, err := io.ReadFull(r, p); err != nil {
			b.Fatal(err)
		}
		// Keep the stream open and feed it more ciphertext without another IV.
		body := wire[len(wire)-len(p):]
		for b.Loop() {
			src.Reset(body)
			if n, err := r.Read(p); n != len(p) || err != nil {
				b.Fatalf("read %d bytes, error %v", n, err)
			}
		}
	})
}

func BenchmarkEncode(b *testing.B) {
	key := []byte("benchmark")
	benchCryptoSizes(b, func(b *testing.B, p []byte) {
		for b.Loop() {
			if _, err := Encode(p, key); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkDecode(b *testing.B) {
	key := []byte("benchmark")
	benchCryptoSizes(b, func(b *testing.B, p []byte) {
		wire, err := Encode(p, key)
		if err != nil {
			b.Fatal(err)
		}
		buf := make([]byte, len(wire))
		for b.Loop() {
			copy(buf, wire) // Decode decrypts in place.
			if _, err := Decode(buf, key); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkNewWriterAndReader(b *testing.B) {
	key := []byte("benchmark")
	src := bytes.NewReader(nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := NewWriter(io.Discard, key); err != nil {
			b.Fatal(err)
		}
		NewReader(src, key)
	}
}
