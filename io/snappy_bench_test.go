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

package io

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"unsafe"

	"github.com/golang/snappy"
)

func benchPayloads(b *testing.B, run func(*testing.B, []byte)) {
	for _, data := range []string{"Pattern", "Random"} {
		for _, size := range []struct {
			name string
			n    int
		}{
			{"16B", 16},
			{"128B", 128},
			{"1KiB", 1 << 10},
			{"4095B", 4095},
			{"4096B", 4096},
			{"64KiB", 64 << 10},
			{"1MiB", 1 << 20},
		} {
			b.Run(data+"/"+size.name, func(b *testing.B) {
				run(b, testData(size.n, data == "Random"))
			})
		}
	}
}

// Compare steady-state writes to an in-memory sink on both sides of the
// raw copy threshold. This excludes the cost of network syscalls.
func BenchmarkSnappyWrite(b *testing.B) {
	benchPayloads(b, func(b *testing.B, p []byte) {
		for _, option := range writerOptions {
			b.Run(option.name, func(b *testing.B) {
				w := option.new(io.Discard)
				if _, err := w.Write(p); err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(len(p)))
				for b.Loop() {
					if n, err := w.Write(p); n != len(p) || err != nil {
						b.Fatalf("wrote %d bytes, error %v", n, err)
					}
				}
				size := unsafe.Sizeof(snappy.Writer{})
				if _, ok := w.(*snappyWriter); ok {
					size = unsafe.Sizeof(snappyWriter{})
				}
				b.ReportMetric(float64(size), "struct-B")
			})
		}
	})
}

type resetReader interface {
	io.Reader
	Reset(io.Reader)
}

// Decode one whole stream per iteration using the same scratch storage.
func BenchmarkSnappyRead(b *testing.B) {
	benchPayloads(b, func(b *testing.B, p []byte) {
		wire := referenceStream(b, p)
		dst := make([]byte, len(p))
		for _, option := range []struct {
			name string
			r    resetReader
			size uintptr
		}{
			{"NewReader", snappy.NewReader(nil), unsafe.Sizeof(snappy.Reader{})},
			{"Framing", &snappyReader{}, unsafe.Sizeof(snappyReader{})},
		} {
			b.Run(option.name, func(b *testing.B) {
				src := bytes.NewReader(wire)
				option.r.Reset(src)
				if _, err := io.ReadFull(option.r, dst); err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(len(p)))
				for b.Loop() {
					src.Reset(wire)
					option.r.Reset(src)
					if _, err := io.ReadFull(option.r, dst); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(option.size), "struct-B")
			})
		}
	})
}

type benchTransport struct{ bytes.Reader }

func (*benchTransport) Write(p []byte) (int, error) { return len(p), nil }
func (*benchTransport) Close() error                { return nil }

// Include wrapper construction, one read and write, Close and optional recycle.
func BenchmarkSnappyReuse(b *testing.B) {
	p := testData(1024, false)
	wire := referenceStream(b, p)
	for _, name := range []string{"Fresh", "Pool"} {
		b.Run(name, func(b *testing.B) {
			var transport benchTransport
			dst := make([]byte, len(p))
			b.SetBytes(int64(2 * len(p)))
			for b.Loop() {
				transport.Reset(wire)
				var c io.ReadWriteCloser
				var recycle func()
				if name == "Pool" {
					c, recycle = WithCompressionFromPool(&transport)
				} else {
					c = WithCompression(&transport)
				}
				if _, err := io.ReadFull(c, dst); err != nil {
					b.Fatal(err)
				}
				if _, err := c.Write(p); err != nil {
					b.Fatal(err)
				}
				if err := c.Close(); err != nil {
					b.Fatal(err)
				}
				if recycle != nil {
					recycle()
				}
			}
		})
	}
}

// Wait for the peer to decode each message before issuing the next Write.
func BenchmarkSnappyInteractive(b *testing.B) {
	for _, size := range []int{16, 4095, 4096} {
		p := testData(size, true)
		for _, option := range writerOptions {
			b.Run(fmt.Sprintf("%dB/%s", size, option.name), func(b *testing.B) {
				a, peer := net.Pipe()
				defer a.Close()
				defer peer.Close()
				w := option.new(a)
				received := make(chan error, 1)
				go func() {
					r := snappy.NewReader(peer)
					buf := make([]byte, len(p))
					for {
						_, err := io.ReadFull(r, buf)
						received <- err
						if err != nil {
							return
						}
					}
				}()
				if _, err := w.Write(p); err != nil {
					b.Fatal(err)
				}
				if err := <-received; err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(len(p)))
				for b.Loop() {
					if _, err := w.Write(p); err != nil {
						b.Fatal(err)
					}
					if err := <-received; err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
