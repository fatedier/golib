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
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/golang/snappy"
	"github.com/stretchr/testify/require"
)

func connectionPair(t *testing.T, tcp bool) (net.Conn, net.Conn) {
	t.Helper()
	var a, b net.Conn
	deadline := time.Now().Add(5 * time.Second)
	if tcp {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		defer ln.Close()
		require.NoError(t, ln.SetDeadline(deadline))
		a, err = net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
		require.NoError(t, err)
		b, err = ln.Accept()
		require.NoError(t, err)
	} else {
		a, b = net.Pipe()
	}
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	require.NoError(t, a.SetDeadline(deadline))
	require.NoError(t, b.SetDeadline(deadline))
	return a, b
}

type writeResult struct {
	n   int
	err error
}

func startWrite(w io.Writer, data []byte) <-chan writeResult {
	done := make(chan writeResult, 1)
	go func() {
		n, err := w.Write(data)
		done <- writeResult{n, err}
	}()
	return done
}

// deadlineConn controls when the deadline is armed. All bytes and errors
// come from the real connection, even when a TCP read would span the split.
type deadlineConn struct {
	net.Conn
	until int
}

func (c *deadlineConn) Read(p []byte) (int, error) {
	if c.until == 0 {
		c.until = -1
		if err := c.SetReadDeadline(time.Unix(1, 0)); err != nil {
			return 0, err
		}
	}
	if c.until < 0 {
		return c.Conn.Read(p)
	}
	n, err := c.Conn.Read(p[:min(c.until, len(p))])
	c.until -= n
	return n, err
}

func TestSnappyReadDeadlines(t *testing.T) {
	wire, plain := mixedStream(t)
	for _, transport := range []string{"Pipe", "TCP"} {
		for at := 0; at <= len(wire); at++ {
			t.Run(fmt.Sprintf("%s/%d", transport, at), func(t *testing.T) {
				a, b := connectionPair(t, transport == "TCP")
				c := &deadlineConn{a, at}
				var r io.ReadWriteCloser
				if transport == "Pipe" {
					var recycle func()
					r, recycle = WithCompressionFromPool(c)
					defer recycle()
				} else {
					r = WithCompression(c)
				}
				defer r.Close()
				sent := startWrite(b, wire)
				first, err := io.ReadAll(r)
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
				// Repeat the past deadline as net/http does to interrupt reads.
				for range 3 {
					require.NoError(t, a.SetReadDeadline(time.Unix(1, 0)))
					n, err := r.Read(make([]byte, 1))
					require.ErrorIs(t, err, os.ErrDeadlineExceeded)
					require.Zero(t, n)
				}
				require.NoError(t, a.SetReadDeadline(time.Now().Add(5*time.Second)))
				require.LessOrEqual(t, len(first), len(plain))
				rest := make([]byte, len(plain)-len(first))
				_, err = io.ReadFull(r, rest)
				require.NoError(t, err)
				require.Equal(t, plain, append(first, rest...))
				require.Equal(t, writeResult{n: len(wire)}, <-sent)
				require.NoError(t, b.Close())
				checkStream(t, r, nil, io.EOF)
			})
		}
	}
}

func TestSnappyInterruptPendingRead(t *testing.T) {
	a, b := connectionPair(t, false)
	r := WithCompression(a)
	defer r.Close()
	plain := testData(256, false)
	wire := referenceStream(t, plain)
	buf := make([]byte, len(plain))
	// A pipe Write completes once the reader has taken that byte. Expire
	// the deadline while the same Read is still waiting for the rest.
	for i := range len(wire) - 1 {
		require.NoError(t, a.SetReadDeadline(time.Now().Add(time.Second)))
		done := make(chan error, 1)
		go func() {
			_, err := r.Read(buf)
			done <- err
		}()
		_, err := b.Write(wire[i : i+1])
		require.NoError(t, err)
		require.NoError(t, a.SetReadDeadline(time.Unix(1, 0)))
		require.ErrorIs(t, <-done, os.ErrDeadlineExceeded)
	}
	require.NoError(t, a.SetReadDeadline(time.Now().Add(time.Second)))
	sent := startWrite(b, wire[len(wire)-1:])
	_, err := io.ReadFull(r, buf)
	require.NoError(t, err)
	require.Equal(t, plain, buf)
	require.Equal(t, writeResult{n: 1}, <-sent)
}

func TestSnappyBufferedReadDeadline(t *testing.T) {
	a, b := connectionPair(t, false)
	r := WithCompression(a)
	defer r.Close()
	first := testData(1024, false)
	wire := referenceStream(t, first, []byte("next"))
	sent := startWrite(b, wire)
	var one [1]byte
	_, err := io.ReadFull(r, one[:])
	require.NoError(t, err)
	require.Equal(t, first[0], one[0])
	require.NoError(t, a.SetReadDeadline(time.Unix(1, 0)))

	// Bytes from the verified first chunk require no more network reads.
	buf := make([]byte, len(first))
	n, err := r.Read(buf)
	require.NoError(t, err)
	require.Equal(t, first[1:], buf[:n])
	n, err = r.Read(buf)
	require.Zero(t, n)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, a.SetReadDeadline(time.Time{}))
	_, err = io.ReadFull(r, buf[:4])
	require.NoError(t, err)
	require.Equal(t, "next", string(buf[:4]))
	require.Equal(t, writeResult{n: len(wire)}, <-sent)
}

func TestSnappyInteractive(t *testing.T) {
	for _, option := range writerOptions {
		t.Run(option.name, func(t *testing.T) {
			a, b := connectionPair(t, false)
			w := option.new(a)
			r := snappy.NewReader(b)
			for _, msg := range []string{"?", "ping", "again"} {
				// No next write or Close until the peer has received this message.
				done := startWrite(w, []byte(msg))
				buf := make([]byte, len(msg))
				_, err := io.ReadFull(r, buf)
				require.NoError(t, err)
				require.Equal(t, msg, string(buf))
				require.Equal(t, writeResult{n: len(msg)}, <-done)
			}
			require.NoError(t, w.Close())
		})
	}
}

type countedBuffer struct {
	bytes.Buffer
	calls int
}

func (b *countedBuffer) Write(p []byte) (int, error) {
	b.calls++
	return b.Buffer.Write(p)
}

func TestSnappyWriteCalls(t *testing.T) {
	for _, option := range writerOptions {
		t.Run(option.name, func(t *testing.T) {
			var dst countedBuffer
			w := option.new(&dst)
			for _, p := range [][]byte{nil, {}} {
				n, err := w.Write(p)
				require.NoError(t, err)
				require.Zero(t, n)
			}
			require.Zero(t, dst.calls)
			for _, raw := range []bool{true, false} {
				dst.calls = 0
				p := testData(2*blockSize, raw)
				n, err := w.Write(p)
				require.NoError(t, err)
				require.Equal(t, len(p), n)
				want := 2
				if raw {
					want = 4 // Each full raw block has a separate header.
				}
				require.Equal(t, want, dst.calls)
			}
			require.NoError(t, w.Close())
		})
	}

	const (
		header = headerSize + crcSize
		first  = len(streamID) + header
	)
	for _, tc := range []struct {
		size   int
		writes []int
	}{
		{16, []int{first + 16}},
		{4095, []int{first + 4095}},
		{4096, []int{first, 4096}},
		{blockSize, []int{first, blockSize}},
		{blockSize + 4095, []int{first, blockSize, header + 4095}},
		{blockSize + 4096, []int{first, blockSize, header, 4096}},
		{2 * blockSize, []int{first, blockSize, header, blockSize}},
	} {
		t.Run(fmt.Sprintf("Raw/%d", tc.size), func(t *testing.T) {
			data := testData(tc.size, true)
			var wire bytes.Buffer
			calls := 0
			w := &snappyWriter{dst: writeFunc(func(p []byte) (int, error) {
				require.Less(t, calls, len(tc.writes))
				require.Equal(t, tc.writes[calls], len(p))
				// Every separate payload must alias its block in the caller's slice.
				if calls%2 == 1 {
					require.Same(t, &data[calls/2*blockSize], &p[0])
				}
				calls++
				return wire.Write(p)
			})}
			n, err := w.Write(data)
			require.NoError(t, err)
			require.Equal(t, len(data), n)
			require.Equal(t, len(tc.writes), calls)
			require.Equal(t, referenceStream(t, data), wire.Bytes())
			checkStream(t, snappy.NewReader(&wire), data, io.EOF)
		})
	}
}

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(p []byte) (int, error) { return f(p) }

func TestSnappyPartialWriteComparison(t *testing.T) {
	p := []byte("ping")
	for _, option := range writerOptions {
		t.Run(option.name, func(t *testing.T) {
			// A broken sink returns a short count without the required error.
			w := option.new(writeFunc(func([]byte) (int, error) { return 1, nil }))
			n, err := w.Write(p)
			if option.name == "Framing" {
				require.Zero(t, n)
				require.ErrorIs(t, err, io.ErrShortWrite)
			} else {
				require.Equal(t, len(p), n)
				require.NoError(t, err)
			}

			w = option.new(writeFunc(func([]byte) (int, error) { return 1, os.ErrDeadlineExceeded }))
			n, err = w.Write(p)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			if option.name == "BufferedFlush" {
				// Write accepted all bytes before Flush failed.
				require.Equal(t, len(p), n)
			} else {
				require.Zero(t, n)
			}
		})
	}
}

func TestSnappyWriteFailures(t *testing.T) {
	failed := errors.New("write failed")
	compressed := testData(2*blockSize, false)
	raw := testData(2*blockSize, true)
	for _, tc := range []struct {
		name     string
		data     []byte
		at       int
		accepted int // Negative means the entire argument to this Write.
		err      error
		want     writeResult
	}{
		{"NoProgress", compressed, 1, 0, nil, writeResult{0, io.ErrShortWrite}},
		{"Short", compressed, 1, 2, nil, writeResult{0, io.ErrShortWrite}},
		{"Closed", compressed, 1, 0, net.ErrClosed, writeResult{0, net.ErrClosed}},
		{"Partial", compressed, 1, 20, failed, writeResult{0, failed}},
		{"NextShort", compressed, 2, 1, nil, writeResult{blockSize, io.ErrShortWrite}},
		{"NextTimeout", compressed, 2, 2, os.ErrDeadlineExceeded, writeResult{blockSize, os.ErrDeadlineExceeded}},
		{"CompleteWithError", compressed, 2, -1, failed, writeResult{2 * blockSize, failed}},
		{"SmallRawShort", raw[:4095], 1, 2, nil, writeResult{0, io.ErrShortWrite}},
		{"HeaderShort", raw, 1, 2, nil, writeResult{0, io.ErrShortWrite}},
		{"HeaderError", raw, 1, 0, failed, writeResult{0, failed}},
		{"HeaderCompleteWithError", raw, 1, -1, failed, writeResult{0, failed}},
		{"PayloadShort", raw, 2, blockSize - 1, nil, writeResult{0, io.ErrShortWrite}},
		{"PayloadError", raw, 2, 20, failed, writeResult{0, failed}},
		{"PayloadCompleteWithError", raw, 2, -1, failed, writeResult{blockSize, failed}},
		{"NextHeaderError", raw, 3, -1, failed, writeResult{blockSize, failed}},
		{"NextPayloadShort", raw, 4, 0, nil, writeResult{blockSize, io.ErrShortWrite}},
		{"NextPayloadTimeout", raw, 4, 2, os.ErrDeadlineExceeded, writeResult{blockSize, os.ErrDeadlineExceeded}},
		{"NextPayloadCompleteWithError", raw, 4, -1, failed, writeResult{2 * blockSize, failed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var w snappyWriter
			w.Reset(writeFunc(func(p []byte) (int, error) {
				calls++
				if calls != tc.at {
					return len(p), nil
				}
				if tc.accepted < 0 {
					return len(p), tc.err
				}
				return tc.accepted, tc.err
			}))
			n, err := w.Write(tc.data)
			require.Equal(t, tc.want, writeResult{n, err})
			n, err = w.Write([]byte("retry"))
			require.Zero(t, n)
			require.Equal(t, tc.want.err, err)
			require.Equal(t, tc.want.err, w.Close())
			require.Equal(t, tc.at, calls)
			var dst bytes.Buffer
			w.Reset(&dst)
			_, err = w.Write([]byte("new"))
			require.NoError(t, err)
			require.NoError(t, w.Close())
			checkStream(t, snappy.NewReader(&dst), []byte("new"), io.EOF)
		})
	}
}

func TestSnappyWriteDeadline(t *testing.T) {
	for _, accepted := range []int{0, 1, 17, 25} {
		t.Run(fmt.Sprint(accepted), func(t *testing.T) {
			a, b := connectionPair(t, false)
			w := &snappyWriter{dst: a}
			p := testData(512, false)
			if accepted == 0 {
				require.NoError(t, a.SetWriteDeadline(time.Unix(1, 0)))
			}
			done := startWrite(w, p)
			if accepted > 0 {
				prefix := make([]byte, accepted)
				_, err := io.ReadFull(b, prefix)
				require.NoError(t, err)
				require.Equal(t, referenceStream(t, p)[:accepted], prefix)
				require.NoError(t, a.SetWriteDeadline(time.Unix(1, 0)))
			}
			got := <-done
			require.Zero(t, got.n)
			require.ErrorIs(t, got.err, os.ErrDeadlineExceeded)
			require.NoError(t, a.SetWriteDeadline(time.Now().Add(time.Second)))
			n, err := w.Write(p)
			require.Zero(t, n)
			require.Same(t, got.err, err)
		})
	}
}

func TestSnappyResetAndPool(t *testing.T) {
	wire := referenceStream(t, testData(256, false))
	badCRC := bytes.Clone(wire)
	badCRC[14] ^= 1
	badBlock := joinBytes([]byte(streamID), chunk(0, []byte{0, 0, 0, 0, 1, 0}))
	fresh := []byte("fresh")
	next := referenceStream(t, fresh)
	for _, tc := range []struct {
		name   string
		wire   []byte
		at     int
		fault  error
		expect error
	}{
		{"EOF", wire, len(wire), io.EOF, io.EOF},
		{"Header", wire, 12, networkError(true), networkError(true)},
		{"Body", wire, 19, os.ErrDeadlineExceeded, os.ErrDeadlineExceeded},
		{"CRC", badCRC, len(badCRC), io.EOF, snappy.ErrCorrupt},
		{"Block", badBlock, len(badBlock), io.EOF, snappy.ErrCorrupt},
		{"Closed", wire, 14, net.ErrClosed, net.ErrClosed},
		{"Unread", wire, len(wire), io.EOF, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := func() io.Reader { return splitAt(tc.wire, tc.at, tc.fault, true) }
			exercise := func(r io.Reader) {
				if tc.expect == io.EOF {
					checkStream(t, r, testData(256, false), io.EOF)
					return
				}
				n, err := r.Read(make([]byte, 1))
				require.Equal(t, tc.expect, err)
				if tc.expect == nil {
					require.Equal(t, 1, n)
				} else {
					require.Zero(t, n)
				}
			}

			// sync.Pool may discard any object. Force reuse of the identical
			// reader separately so a fresh allocation cannot hide a bad Reset.
			r := &snappyReader{src: source()}
			exercise(r)
			r.Reset(bytes.NewReader(next))
			checkStream(t, r, fresh, io.EOF)
			r.Reset(bytes.NewReader(next[10:]))
			checkStream(t, r, nil, snappy.ErrCorrupt)

			old, recycle := WithCompressionFromPool(WrapReadWriteCloser(source(), io.Discard, nil))
			exercise(old)
			_, err := old.Write([]byte("old"))
			require.NoError(t, err)
			require.NoError(t, old.Close())
			recycle()
			recycle()

			var output bytes.Buffer
			c, release := WithCompressionFromPool(WrapReadWriteCloser(bytes.NewReader(next), &output, nil))
			defer release()
			defer c.Close()
			_, err = old.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.ErrClosedPipe)
			_, err = old.Write(fresh)
			require.ErrorIs(t, err, io.ErrClosedPipe)
			checkStream(t, c, fresh, io.EOF)
			_, err = c.Write(fresh)
			require.NoError(t, err)
			require.Equal(t, next, output.Bytes())
		})
	}
}

func TestSnappyCloseSemantics(t *testing.T) {
	for _, pooled := range []bool{false, true} {
		// A transport with a no-op Close makes the writer's own Close observable.
		var dst bytes.Buffer
		wire := referenceStream(t, []byte("drain"))
		src := WrapReadWriteCloser(bytes.NewReader(wire), &dst, nil)
		var c io.ReadWriteCloser
		if pooled {
			var recycle func()
			c, recycle = WithCompressionFromPool(src)
			defer recycle()
		} else {
			c = WithCompression(src)
		}
		_, err := c.Read(make([]byte, 1))
		require.NoError(t, err)
		require.NoError(t, c.Close())
		require.NoError(t, c.Close())
		checkStream(t, c, []byte("rain"), io.EOF)
		_, err = c.Write([]byte("test"))
		if pooled {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, io.ErrClosedPipe)
		}
	}
}

type blockingConn struct {
	net.Conn
	reading, writing chan struct{}
}

func (c *blockingConn) Read(p []byte) (int, error) {
	close(c.reading)
	return c.Conn.Read(p)
}

func (c *blockingConn) Write(p []byte) (int, error) {
	close(c.writing)
	return c.Conn.Write(p)
}

func TestSnappyConcurrentCloseRecycle(t *testing.T) {
	for _, pooled := range []bool{false, true} {
		a, _ := connectionPair(t, false)
		transport := &blockingConn{a, make(chan struct{}), make(chan struct{})}
		var c io.ReadWriteCloser
		recycle := func() {}
		if pooled {
			c, recycle = WithCompressionFromPool(transport)
		} else {
			c = WithCompression(transport)
		}
		read := make(chan error, 1)
		go func() {
			_, err := c.Read(make([]byte, 1))
			read <- err
		}()
		write := startWrite(c, []byte("blocked"))
		<-transport.reading
		<-transport.writing
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(recycle)
		}
		require.NoError(t, c.Close())
		wg.Wait()
		require.ErrorIs(t, <-read, io.ErrClosedPipe)
		require.ErrorIs(t, (<-write).err, io.ErrClosedPipe)
		if pooled {
			_, err := c.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.ErrClosedPipe)
		}
	}
}
