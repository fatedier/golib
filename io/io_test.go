// Copyright 2017 fatedier, fatedier@gmail.com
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/golib/crypto"
	"github.com/fatedier/golib/pool"
)

type joinEndpoint struct {
	src      io.Reader
	dst      bytes.Buffer
	readBuf  *byte
	writeBuf *byte
	closes   atomic.Int32
}

func (c *joinEndpoint) Read(p []byte) (int, error) {
	if len(p) != 32<<10 || cap(p) != 32<<10 {
		return 0, fmt.Errorf("unexpected read buffer len=%d cap=%d", len(p), cap(p))
	}
	c.readBuf = &p[0]
	return c.src.Read(p)
}

func (c *joinEndpoint) Write(p []byte) (int, error) {
	c.writeBuf = &p[0]
	return c.dst.Write(p)
}

func (c *joinEndpoint) Close() error {
	c.closes.Add(1)
	return nil
}

type fastPathEndpoint struct{ io.ReadWriteCloser }

func (fastPathEndpoint) WriteTo(io.Writer) (int64, error) {
	return 0, errors.New("unexpected WriteTo")
}

func (fastPathEndpoint) ReadFrom(io.Reader) (int64, error) {
	return 0, errors.New("unexpected ReadFrom")
}

func TestJoin(t *testing.T) {
	from1 := bytes.Repeat([]byte("out"), 24<<10)
	from2 := []byte("in")
	for _, both := range []bool{false, true} {
		t.Run(fmt.Sprintf("bothFastPaths=%t", both), func(t *testing.T) {
			c1 := &joinEndpoint{src: bytes.NewReader(from1)}
			c2 := &joinEndpoint{src: bytes.NewReader(from2)}
			var second io.ReadWriteCloser = c2
			if both {
				second = fastPathEndpoint{c2}
			}

			in, out, errs := Join(fastPathEndpoint{c1}, second)
			require.Empty(t, errs)
			require.Equal(t, int64(len(from2)), in)
			require.Equal(t, int64(len(from1)), out)
			require.Equal(t, from2, c1.dst.Bytes())
			require.Equal(t, from1, c2.dst.Bytes())
			require.Same(t, c1.readBuf, c2.writeBuf)
			require.Same(t, c2.readBuf, c1.writeBuf)
			require.Equal(t, int32(2), c1.closes.Load())
			require.Equal(t, int32(2), c2.closes.Load())
		})
	}
}

func TestJoinBufferReuse(t *testing.T) {
	// A pool can drop a buffer or hand it to a different goroutine.
	for range 64 {
		buf := pool.GetBuf(32 << 10)
		first := &buf[0]
		pool.PutBuf(buf)
		c1 := &joinEndpoint{src: bytes.NewReader(nil)}
		c2 := &joinEndpoint{src: bytes.NewReader(nil)}
		_, _, errs := Join(c1, c2)
		require.Empty(t, errs)
		if first == c1.readBuf || first == c2.readBuf {
			return
		}
	}
	t.Fatal("Join never read into a buffer from the 32 KiB pool")
}

func TestJoinErrors(t *testing.T) {
	readErr := errors.New("read failed")
	writeErr := errors.New("write failed")
	c1 := WrapReadWriteCloser(bytes.NewReader([]byte("out")), io.Discard, nil)
	c2 := WrapReadWriteCloser(splitAt([]byte("in"), 2, readErr, true), writeFunc(func([]byte) (int, error) {
		return 1, writeErr
	}), nil)

	in, out, errs := Join(c1, c2)
	require.Equal(t, int64(2), in)
	require.Equal(t, int64(1), out)
	require.Equal(t, []error{readErr, writeErr}, errs)
}

func TestCopyWithBuf(t *testing.T) {
	readErr := errors.New("read failed")
	writeErr := errors.New("write failed")
	for _, tc := range []struct {
		name     string
		readErr  error
		nw       int
		writeErr error
		wantN    int64
		wantErr  error
	}{
		{"EOFWithData", io.EOF, 3, nil, 3, nil},
		{"ErrorWithData", readErr, 3, nil, 3, readErr},
		{"ShortWrite", io.EOF, 2, nil, 2, io.ErrShortWrite},
		{"WriteError", readErr, 1, writeErr, 1, writeErr},
		{"NegativeWrite", io.EOF, -1, nil, 0, errInvalidWrite},
		{"ExcessWrite", io.EOF, 4, nil, 0, errInvalidWrite},
		{"InvalidWithError", io.EOF, -1, writeErr, 0, writeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := splitAt([]byte("abc"), 3, tc.readErr, true)
			dst := writeFunc(func(p []byte) (int, error) {
				require.Equal(t, "abc", string(p))
				return tc.nw, tc.writeErr
			})
			n, err := copyWithBuf(dst, src, make([]byte, 8))
			require.Equal(t, tc.wantN, n)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func joinListener(t testing.TB) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func joinTCPToStream(t testing.TB, ln *net.TCPListener, data []byte, dst *bytes.Buffer, avoidTimeWait bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, ln.SetDeadline(deadline))
	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), 5*time.Second)
	require.NoError(t, err)
	peer := conn.(*net.TCPConn)
	defer peer.Close()
	tcp, err := ln.AcceptTCP()
	require.NoError(t, err)
	defer tcp.Close()
	require.NoError(t, peer.SetDeadline(deadline))
	require.NoError(t, tcp.SetDeadline(deadline))
	if avoidTimeWait {
		// The peer reads the greeting before sending data. Join resets this socket
		// only after it has read the payload and the EOF from peer.CloseWrite.
		require.NoError(t, tcp.SetLinger(0))
	}

	// Like a wrapped yamux or TLS stream, keep the reverse read pending until Close.
	const greeting = "ready"
	r, w := io.Pipe()
	defer r.Close()
	stream := WrapReadWriteCloser(io.MultiReader(bytes.NewReader([]byte(greeting)), r), dst, w.Close)
	var wg sync.WaitGroup
	var peerErr error
	wg.Go(func() {
		var msg [len(greeting)]byte
		_, err := io.ReadFull(peer, msg[:])
		if err == nil && string(msg[:]) != greeting {
			err = fmt.Errorf("unexpected greeting %q", msg)
		}
		if err == nil {
			_, err = peer.Write(data)
		}
		if avoidTimeWait {
			peerErr = errors.Join(err, peer.CloseWrite())
		} else {
			peerErr = errors.Join(err, peer.Close())
		}
	})

	in, out, errs := Join(tcp, stream)
	wg.Wait()
	require.NoError(t, peerErr)
	if len(errs) != 0 || in != int64(len(greeting)) || out != int64(len(data)) || dst.Len() != len(data) {
		t.Fatalf("Join: in=%d out=%d received=%d errors=%v", in, out, dst.Len(), errs)
	}
}

func TestJoinTCPToStream(t *testing.T) {
	data := bytes.Repeat([]byte("loopback"), 16<<10)
	var dst bytes.Buffer
	joinTCPToStream(t, joinListener(t), data, &dst, false)
	require.Equal(t, data, dst.Bytes())
}

func BenchmarkJoinTCPToStream(b *testing.B) {
	ln := joinListener(b)
	data := bytes.Repeat([]byte("forward!"), 128<<10)
	var dst bytes.Buffer
	dst.Grow(len(data))
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		dst.Reset()
		joinTCPToStream(b, ln, data, &dst, true)
	}
}

func TestWithCompression(t *testing.T) {
	assert := assert.New(t)

	// Forward compression bytes.
	pr, pw := io.Pipe()
	pr2, pw2 := io.Pipe()

	conn1 := WrapReadWriteCloser(pr, pw2, nil)
	conn2 := WrapReadWriteCloser(pr2, pw, nil)

	compressionStream1 := WithCompression(conn1)
	compressionStream2 := WithCompression(conn2)

	var (
		n   int
		err error
	)

	text := "1234567812345678"
	buf := make([]byte, 256)

	go compressionStream1.Write([]byte(text))
	n, err = compressionStream2.Read(buf)
	assert.NoError(err)
	assert.Equal(text, string(buf[:n]))

	go compressionStream2.Write([]byte(text))
	n, err = compressionStream1.Read(buf)
	assert.NoError(err)
	assert.Equal(text, string(buf[:n]))
}

func TestWithEncryption(t *testing.T) {
	assert := assert.New(t)
	var (
		n   int
		err error
	)
	text1 := "Go is expressive, concise, clean, and efficient. Its concurrency mechanisms make it easy to write programs" +
		"that get the most out of multicore and networked machines, while its novel type system enables flexible and modular program construction." +
		" Go compiles quickly to machine code yet has the convenience of garbage collection and the power of run-time reflection." +
		" It's a fast, statically typed, compiled language that feels like a dynamically typed, interpreted language."
	text2 := "An interactive introduction to Go in three sections. The first section covers basic syntax and data structures; " +
		"the second discusses methods and interfaces; and the third introduces Go's concurrency primitives." +
		" Each section concludes with a few exercises so you can practice what you've learned. You can take the tour online or install it locally with"
	key := "authkey"

	// Forward enrypted bytes.
	pr, pw := io.Pipe()
	pr2, pw2 := io.Pipe()
	pr3, pw3 := io.Pipe()
	pr4, pw4 := io.Pipe()
	pr5, pw5 := io.Pipe()
	pr6, pw6 := io.Pipe()

	conn1 := WrapReadWriteCloser(pr, pw2, nil)
	conn2 := WrapReadWriteCloser(pr2, pw, nil)
	conn3 := WrapReadWriteCloser(pr3, pw4, nil)
	conn4 := WrapReadWriteCloser(pr4, pw3, nil)
	conn5 := WrapReadWriteCloser(pr5, pw6, nil)
	conn6 := WrapReadWriteCloser(pr6, pw5, nil)

	encryptStream1, err := WithEncryption(conn3, []byte(key))
	assert.NoError(err)
	encryptStream2, err := WithEncryption(conn4, []byte(key))
	assert.NoError(err)

	go Join(conn2, encryptStream1)
	go Join(encryptStream2, conn5)

	buf := make([]byte, 1024)

	conn1.Write([]byte(text1))
	conn6.Write([]byte(text2))

	n, err = conn6.Read(buf)
	assert.NoError(err)
	assert.Equal(text1, string(buf[:n]))

	_, err = conn1.Read(buf)
	assert.NoError(err)
}

func TestWithAEADEncryption(t *testing.T) {
	text1 := "Go is expressive, concise, clean, and efficient. Its concurrency mechanisms make it easy to write programs."
	text2 := "An interactive introduction to Go in three sections."
	key := []byte("0123456789abcdef0123456789abcdef")

	pr, pw := io.Pipe()
	pr2, pw2 := io.Pipe()
	conn1 := WrapReadWriteCloser(pr, pw2, nil)
	conn2 := WrapReadWriteCloser(pr2, pw, nil)

	opts := crypto.AEADStreamOptions{
		Algorithm: crypto.AEADAlgorithmXChaCha20Poly1305,
		Key:       key,
	}
	encryptStream1, err := WithAEADEncryption(conn1, opts)
	require.NoError(t, err)
	encryptStream2, err := WithAEADEncryption(conn2, opts)
	require.NoError(t, err)

	buf := make([]byte, 256)

	go func() {
		_, _ = encryptStream1.Write([]byte(text1))
	}()
	n, err := encryptStream2.Read(buf)
	require.NoError(t, err)
	require.Equal(t, text1, string(buf[:n]))

	go func() {
		_, _ = encryptStream2.Write([]byte(text2))
	}()
	n, err = encryptStream1.Read(buf)
	require.NoError(t, err)
	require.Equal(t, text2, string(buf[:n]))

	require.NoError(t, encryptStream1.Close())
	require.NoError(t, encryptStream2.Close())
}
