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

func BenchmarkNewAEADStreamPair(b *testing.B) {
	for _, algorithm := range aeadTestAlgorithms {
		b.Run(string(algorithm), func(b *testing.B) {
			opts := testAEADOptions(algorithm, 0)
			src := bytes.NewReader(nil)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := NewAEADStreamWriter(io.Discard, opts); err != nil {
					b.Fatal(err)
				}
				if _, err := NewAEADStreamReader(src, opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func benchAEADStreamSizes(b *testing.B, run func(*testing.B, AEADStreamOptions, []byte)) {
	for _, algorithm := range aeadTestAlgorithms {
		opts := testAEADOptions(algorithm, 0)
		for _, size := range []struct {
			name string
			n    int
		}{
			{"128B", 128},
			{"1KiB", 1 << 10},
			{"32KiB", 32 << 10},
			{"64KiB", 64 << 10},
			{"128KiB", 128 << 10}, // Two default frames per operation.
		} {
			b.Run(string(algorithm)+"/"+size.name, func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(size.n))
				run(b, opts, make([]byte, size.n))
			})
		}
	}
}

func BenchmarkAEADStreamWriterWrite(b *testing.B) {
	benchAEADStreamSizes(b, func(b *testing.B, opts AEADStreamOptions, p []byte) {
		w, err := NewAEADStreamWriter(io.Discard, opts)
		if err != nil {
			b.Fatal(err)
		}
		// Send the stream nonce and warm up the frame buffer.
		if _, err := w.Write(p); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if n, err := w.Write(p); n != len(p) || err != nil {
				b.Fatalf("wrote %d bytes, error %v", n, err)
			}
		}
	})
}

func BenchmarkAEADStreamReaderRead(b *testing.B) {
	benchAEADStreamSizes(b, func(b *testing.B, opts AEADStreamOptions, p []byte) {
		var wire bytes.Buffer
		w, err := NewAEADStreamWriter(&wire, opts)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := w.Write(p); err != nil {
			b.Fatal(err)
		}
		src := bytes.NewReader(wire.Bytes())
		r, err := NewAEADStreamReader(src, opts)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(r, p); err != nil {
			b.Fatal(err)
		}
		// Replay the same authenticated frames without rereading the stream nonce.
		frames := wire.Bytes()[len(r.streamNonce):]
		for b.Loop() {
			src.Reset(frames)
			copy(r.nonce, r.streamNonce)
			r.frameCount = 0
			if _, err := io.ReadFull(r, p); err != nil {
				b.Fatal(err)
			}
		}
	})
}
