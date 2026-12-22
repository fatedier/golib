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

func BenchmarkNewBlock(b *testing.B) {
	key := []byte("benchmark")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := NewBlock(key); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNewWriterAndReaderWithBlock(b *testing.B) {
	block, err := NewBlock([]byte("benchmark"))
	if err != nil {
		b.Fatal(err)
	}
	src := bytes.NewReader(nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := NewWriterWithBlock(io.Discard, block); err != nil {
			b.Fatal(err)
		}
		if _, err := NewReaderWithBlock(src, block); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWriterFirstWriteWithBlock(b *testing.B) {
	block, err := NewBlock([]byte("benchmark"))
	if err != nil {
		b.Fatal(err)
	}
	benchCryptoSizes(b, func(b *testing.B, p []byte) {
		for b.Loop() {
			w, err := NewWriterWithBlock(io.Discard, block)
			if err != nil {
				b.Fatal(err)
			}
			if n, err := w.Write(p); n != len(p) || err != nil {
				b.Fatalf("wrote %d bytes, error %v", n, err)
			}
		}
	})
}
