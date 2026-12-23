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
	"crypto/aes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	testCFB      = "aes-128-cfb"
	firstPayload = "first payload spanning a block"
	lastPayload  = "last payload"
	testPlain    = firstPayload + lastPayload
)

type testStream struct {
	algorithm AEADAlgorithm
	wire      []byte
	prefix    int // IV or stream nonce size.
	firstEnd  int // End of the first frame.
	emptyEnd  int // End of the following zero-payload frame.
}

func testStreams(t testing.TB) []testStream {
	t.Helper()
	wire, err := Encode([]byte(testPlain), testAEADKey())
	require.NoError(t, err)
	return append(testAEADStreams(t), testStream{algorithm: testCFB, wire: wire, prefix: aes.BlockSize})
}

func testAEADStreams(t testing.TB) []testStream {
	t.Helper()
	streams := make([]testStream, 0, len(aeadTestAlgorithms))
	for _, algorithm := range aeadTestAlgorithms {
		var buf bytes.Buffer
		w, err := NewAEADStreamWriter(&buf, testAEADOptions(algorithm, len(testPlain)))
		require.NoError(t, err)
		require.NoError(t, w.writeFrame([]byte(firstPayload)))
		firstEnd := buf.Len()
		require.NoError(t, w.writeFrame(nil))
		emptyEnd := buf.Len()
		require.NoError(t, w.writeFrame([]byte(lastPayload)))
		streams = append(streams, testStream{algorithm, buf.Bytes(), len(w.nonce), firstEnd, emptyEnd})
	}
	return streams
}

func (s testStream) reader(t testing.TB, src io.Reader) io.Reader {
	t.Helper()
	if s.algorithm == testCFB {
		return NewReader(src, testAEADKey())
	}
	r, err := NewAEADStreamReader(src, testAEADOptions(s.algorithm, len(testPlain)))
	require.NoError(t, err)
	return r
}

// prefixResult describes the plaintext and terminal error for a wire prefix.
func (s testStream) prefixResult(at int, err error) (string, error) {
	if s.algorithm == testCFB {
		if err == io.EOF && at > 0 && at < s.prefix {
			err = io.ErrUnexpectedEOF
		}
		return testPlain[:max(0, at-s.prefix)], err
	}
	switch at {
	case 0, s.prefix, s.firstEnd, s.emptyEnd, len(s.wire):
	default:
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
	}
	switch {
	case at == len(s.wire):
		return testPlain, err
	case at >= s.firstEnd:
		return firstPayload, err
	default:
		return "", err
	}
}

// splitSource keeps the suffix available to detect reads past the injected error.
type splitSource struct {
	wire     []byte
	at       int
	fault    error
	withData bool
	after    int
}

func (s *splitSource) Read(p []byte) (int, error) {
	if s.fault == nil {
		s.after++
		if len(s.wire) == 0 {
			return 0, io.EOF
		}
		n := copy(p, s.wire)
		s.wire = s.wire[n:]
		return n, nil
	}
	n := copy(p, s.wire[:s.at])
	s.wire = s.wire[n:]
	s.at -= n
	if s.at > 0 || (n > 0 && !s.withData) {
		return n, nil
	}
	err := s.fault
	s.fault = nil
	return n, err
}

// Read in small pieces so that a pending error must wait for buffered plaintext.
func readUntilError(t *testing.T, r io.Reader) (string, error) {
	t.Helper()
	var buf [3]byte
	var out bytes.Buffer
	for out.Len() <= len(testPlain) {
		n, err := r.Read(buf[:])
		out.Write(buf[:n])
		if err != nil {
			return out.String(), err
		}
		require.Positive(t, n)
	}
	t.Fatal("excess plaintext")
	return "", nil
}

func checkSticky(t *testing.T, r io.Reader, want error) {
	t.Helper()
	for range 2 {
		n, err := r.Read(make([]byte, 1))
		require.Zero(t, n)
		require.Equal(t, want, err)
	}
	if _, ok := r.(*AEADStreamReader); ok {
		want = nil
	}
	for _, p := range [][]byte{nil, {}} {
		n, err := r.Read(p)
		require.Zero(t, n)
		require.Equal(t, want, err)
	}
}

type networkError bool

func (e networkError) Error() string   { return "network error" }
func (e networkError) Temporary() bool { return true }
func (e networkError) Timeout() bool   { return bool(e) }

func TestStreamReaderEverySplit(t *testing.T) {
	faults := []struct {
		err     error
		timeout bool
	}{
		{os.ErrDeadlineExceeded, true},
		{fmt.Errorf("wrap: %w", os.ErrDeadlineExceeded), true},
		{networkError(true), true},
		{fmt.Errorf("wrap: %w", networkError(true)), true},
		{networkError(false), false},
		{fmt.Errorf("wrap: %w", networkError(false)), false},
		{errors.New("timeout"), false},
		{io.EOF, false},
		{io.ErrUnexpectedEOF, false},
	}
	for _, s := range testStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			for _, fault := range faults {
				require.Equal(t, fault.timeout, isReadTimeout(fault.err))
				for at := 0; at <= len(s.wire); at++ {
					for _, withData := range []bool{false, true} {
						src := &splitSource{wire: s.wire, at: at, fault: fault.err, withData: withData}
						r := s.reader(t, src)
						got, err := readUntilError(t, r)
						want, terminal := s.prefixResult(at, fault.err)
						if fault.timeout && withData && s.algorithm != testCFB && at > 0 {
							// A timeout defers authentication of a just-completed frame.
							want, _ = s.prefixResult(at-1, fault.err)
						}
						require.Equalf(t, terminal, err, "offset %d, with data %t", at, withData)
						require.Equalf(t, want, got, "offset %d, with data %t", at, withData)
						if !fault.timeout {
							checkSticky(t, r, terminal)
							require.Zero(t, src.after)
							continue
						}
						require.Zero(t, src.after)
						rest, err := readUntilError(t, r)
						require.Equal(t, io.EOF, err)
						require.Equalf(t, testPlain, got+rest, "offset %d, with data %t", at, withData)
					}
				}
			}
		})
	}
}

func TestReaderIVAndBodyErrors(t *testing.T) {
	wire, err := Encode([]byte(testPlain), testAEADKey())
	require.NoError(t, err)
	for _, fault := range []error{os.ErrDeadlineExceeded, io.EOF, errors.New("failed")} {
		src := &splitSource{wire: wire, at: aes.BlockSize, fault: fault, withData: true}
		r := NewReader(src, testAEADKey())
		buf := make([]byte, len(testPlain))
		n, err := r.Read(buf)
		require.Zero(t, n)
		require.Equal(t, fault, err)
		require.Equal(t, aes.BlockSize, r.ivOffset)
		require.Zero(t, src.after)
		if fault == os.ErrDeadlineExceeded {
			require.Nil(t, r.dec)
			require.NoError(t, r.err)
			n, err = r.Read(buf)
			require.NoError(t, err)
			require.Equal(t, testPlain, string(buf[:n]))
			require.Equal(t, 1, src.after)
		} else {
			require.NotNil(t, r.dec)
			require.Equal(t, fault, r.pendingErr)
			checkSticky(t, r, fault)
			require.Zero(t, src.after)
		}

		src = &splitSource{wire: wire, at: aes.BlockSize + 3, fault: fault, withData: true}
		r = NewReader(src, testAEADKey())
		n, err = r.Read(buf)
		require.Equal(t, testPlain[:3], string(buf[:n]))
		require.Equal(t, fault, err)
		if fault != os.ErrDeadlineExceeded {
			checkSticky(t, r, fault)
		}
	}

	// Block construction errors are recorded before the first read.
	src := bytes.NewReader(wire)
	r := &Reader{r: src, err: aes.KeySizeError(0)}
	checkSticky(t, r, aes.KeySizeError(0))
	require.Equal(t, len(wire), src.Len())
}

func TestNewReaderWithBlockTimeout(t *testing.T) {
	wire, err := Encode([]byte(testPlain), testAEADKey())
	require.NoError(t, err)
	block, err := NewBlock(testAEADKey())
	require.NoError(t, err)
	for at := 0; at <= len(wire); at++ {
		for _, withData := range []bool{false, true} {
			src := &splitSource{wire: wire, at: at, fault: os.ErrDeadlineExceeded, withData: withData}
			r, err := NewReaderWithBlock(src, block)
			require.NoError(t, err)
			got, err := readUntilError(t, r)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.Equalf(t, testPlain[:max(0, at-aes.BlockSize)], got, "offset %d, with data %t", at, withData)
			require.Zero(t, src.after)
			rest, err := readUntilError(t, r)
			require.ErrorIs(t, err, io.EOF)
			require.Equalf(t, testPlain, got+rest, "offset %d, with data %t", at, withData)
			checkSticky(t, r, io.EOF)
		}
	}
}

func TestAEADStreamReaderPhaseTimeout(t *testing.T) {
	for _, s := range testAEADStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			body := s.prefix + aeadFrameHeaderSize
			for _, tc := range []struct {
				at     int
				phase  readPhase
				offset int
			}{
				{s.prefix, readNonce, s.prefix},
				{body, readHeader, aeadFrameHeaderSize},
				{body + 1, readBody, 1},
				{s.firstEnd, readBody, s.firstEnd - body},
			} {
				src := &splitSource{wire: s.wire, at: tc.at, fault: os.ErrDeadlineExceeded, withData: true}
				r := s.reader(t, src).(*AEADStreamReader)
				buf := make([]byte, len(testPlain))
				n, err := r.Read(buf)
				require.Zero(t, n)
				require.Equal(t, os.ErrDeadlineExceeded, err)
				require.Equal(t, tc.phase, r.phase)
				require.Equal(t, tc.offset, r.offset)
				require.Equal(t, s.wire[:s.prefix], r.nonce)
				require.Zero(t, r.frameCount)
				require.NoError(t, r.err)
				n, err = r.Read(buf)
				require.NoError(t, err)
				require.Equal(t, firstPayload, string(buf[:n]))
				require.Equal(t, uint64(1), r.frameCount)
				require.Equal(t, readHeader, r.phase)
				require.Zero(t, r.offset)
				if tc.at == s.firstEnd {
					require.Zero(t, src.after)
				}
			}

			src := &splitSource{wire: s.wire, at: s.prefix, fault: io.EOF, withData: true}
			r := s.reader(t, src).(*AEADStreamReader)
			checkSticky(t, r, io.EOF)
			require.Equal(t, s.wire[:s.prefix], r.streamNonce)
			require.Equal(t, readHeader, r.phase)
			require.Zero(t, r.offset)
			require.Zero(t, src.after)
		})
	}
}

func TestAEADStreamReaderFailedFrame(t *testing.T) {
	for _, s := range testAEADStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			// Stop on the last header or body byte of the second frame.
			// The failure on retry must take precedence over any further I/O.
			headerEnd := s.firstEnd + aeadFrameHeaderSize
			for _, reason := range []string{"authentication", "smaller than overhead", "exceeds limit", "frame count limit"} {
				wire := bytes.Clone(s.wire)
				at := headerEnd
				switch reason {
				case "authentication":
					at = s.emptyEnd
					wire[at-1] ^= 1
				case "smaller than overhead":
					binary.BigEndian.PutUint32(wire[s.firstEnd:], 1)
				case "exceeds limit":
					binary.BigEndian.PutUint32(wire[s.firstEnd:], ^uint32(0))
				}
				src := &splitSource{wire: wire, at: at, fault: os.ErrDeadlineExceeded, withData: true}
				r := s.reader(t, src).(*AEADStreamReader)
				if reason == "frame count limit" {
					r.maxFrameCount = 1
				}
				buf := make([]byte, len(testPlain))
				n, err := r.Read(buf)
				require.NoError(t, err)
				require.Equal(t, firstPayload, string(buf[:n]))
				nonce := bytes.Clone(r.nonce)
				n, err = r.Read(buf)
				require.Zero(t, n)
				require.Equal(t, os.ErrDeadlineExceeded, err)
				require.Equal(t, nonce, r.nonce)
				require.Equal(t, uint64(1), r.frameCount)
				n, err = r.Read(buf)
				require.Zero(t, n)
				require.ErrorContains(t, err, reason)
				checkSticky(t, r, err)
				require.Equal(t, nonce, r.nonce)
				require.Equal(t, uint64(1), r.frameCount)
				require.Zero(t, src.after)
			}
		})
	}
}

type emptyReads int

func (e *emptyReads) Read([]byte) (int, error) {
	if *e == 0 {
		return 0, io.EOF
	}
	*e--
	return 0, nil
}

func TestStreamReaderConsecutiveEmptyReads(t *testing.T) {
	for _, s := range testStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			offsets := []int{1}
			if s.algorithm != testCFB {
				offsets = append(offsets, s.prefix+1, s.prefix+aeadFrameHeaderSize+1)
			}
			for _, at := range offsets {
				a, b, c := emptyReads(99), emptyReads(99), emptyReads(99)
				r := s.reader(t, io.MultiReader(
					bytes.NewReader(s.wire[:at]), &a, bytes.NewReader(s.wire[at:at+1]),
					&b, &splitSource{fault: os.ErrDeadlineExceeded}, &c, bytes.NewReader(s.wire[at+1:]),
				))
				n, err := r.Read(make([]byte, 1))
				require.Zero(t, n)
				require.Equal(t, os.ErrDeadlineExceeded, err)
				got, err := readUntilError(t, r)
				require.Equal(t, io.EOF, err)
				require.Equal(t, testPlain, got)

				empty := emptyReads(100)
				rest := bytes.NewReader(s.wire[at:])
				r = s.reader(t, io.MultiReader(bytes.NewReader(s.wire[:at]), &empty, rest))
				checkSticky(t, r, io.ErrNoProgress)
				require.Zero(t, empty)
				require.Equal(t, len(s.wire)-at, rest.Len())
			}
		})
	}
}

func TestReaderBodyConsecutiveEmptyReads(t *testing.T) {
	wire, err := Encode([]byte(testPlain), testAEADKey())
	require.NoError(t, err)
	a, b, c := emptyReads(99), emptyReads(99), emptyReads(100)
	r := NewReader(io.MultiReader(
		bytes.NewReader(wire[:aes.BlockSize]), &a, bytes.NewReader(wire[aes.BlockSize:aes.BlockSize+1]),
		&b, &splitSource{fault: os.ErrDeadlineExceeded}, &c, bytes.NewReader(wire[aes.BlockSize+1:]),
	), testAEADKey())
	var buf [1]byte
	read99 := func() {
		t.Helper()
		for range 99 {
			n, err := r.Read(buf[:])
			require.Zero(t, n)
			require.NoError(t, err)
		}
	}
	read99()
	n, err := r.Read(buf[:])
	require.NoError(t, err)
	require.Equal(t, testPlain[:1], string(buf[:n]))
	read99()
	n, err = r.Read(buf[:])
	require.Zero(t, n)
	require.Equal(t, os.ErrDeadlineExceeded, err)
	read99()
	checkSticky(t, r, io.ErrNoProgress)
}

func TestStreamReaderEmptyReadsAndGoroutines(t *testing.T) {
	for _, s := range testStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			before := runtime.NumGoroutine()
			src := &splitSource{wire: s.wire, at: 1, fault: os.ErrDeadlineExceeded}
			r := s.reader(t, src)
			emptyRead := func() {
				for _, p := range [][]byte{nil, {}} {
					n, err := r.Read(p)
					require.Zero(t, n)
					require.NoError(t, err)
				}
				require.Zero(t, src.after)
			}
			emptyRead()
			require.Equal(t, len(s.wire), len(src.wire))
			n, err := r.Read(make([]byte, 1))
			require.Zero(t, n)
			require.Equal(t, os.ErrDeadlineExceeded, err)
			emptyRead()
			got, err := readUntilError(t, r)
			require.Equal(t, io.EOF, err)
			require.Equal(t, testPlain, got)
			require.LessOrEqual(t, runtime.NumGoroutine(), before)
		})
	}
}

func tcpStream(t *testing.T, wire []byte) net.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer listener.Close()
	require.NoError(t, listener.SetDeadline(deadline))
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	peer, err := listener.Accept()
	require.NoError(t, err)
	defer peer.Close()
	require.NoError(t, conn.SetReadDeadline(deadline))
	require.NoError(t, peer.SetWriteDeadline(deadline))
	require.NoError(t, writeFull(peer, wire))
	return conn
}

// Expire the real connection's deadline at a deterministic wire offset.
type deadlineReader struct {
	net.Conn
	left int
}

func (r *deadlineReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		r.left = -1
		if err := r.SetReadDeadline(time.Unix(1, 0)); err != nil {
			return 0, err
		}
	}
	if r.left < 0 {
		return r.Conn.Read(p)
	}
	n, err := r.Conn.Read(p[:min(len(p), r.left)])
	r.left -= n
	return n, err
}

func repeatReadDeadline(t *testing.T, conn net.Conn, r io.Reader) {
	t.Helper()
	for range 3 {
		require.NoError(t, conn.SetReadDeadline(time.Unix(1, 0)))
		n, err := r.Read(make([]byte, 1))
		require.Zero(t, n)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	}
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
}

func TestStreamReaderTCPDeadlines(t *testing.T) {
	for _, s := range testStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			src := &deadlineReader{Conn: tcpStream(t, s.wire)}
			r := s.reader(t, src)
			offsets := []int{1, s.prefix + 1}
			if s.algorithm != testCFB {
				offsets = append(offsets, s.prefix+aeadFrameHeaderSize+1)
			}
			var out bytes.Buffer
			previous := 0
			for _, at := range offsets {
				src.left = at - previous
				previous = at
				part, err := readUntilError(t, r)
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
				out.WriteString(part)
				repeatReadDeadline(t, src, r)
			}
			if s.algorithm != testCFB {
				buf := make([]byte, len(testPlain))
				n, err := r.Read(buf[:1])
				require.NoError(t, err)
				out.Write(buf[:n])
				require.NoError(t, src.SetReadDeadline(time.Unix(1, 0)))
				n, err = r.Read(buf)
				require.NoError(t, err)
				out.Write(buf[:n])
				require.Equal(t, firstPayload, out.String())
				repeatReadDeadline(t, src, r)
			}
			rest, err := readUntilError(t, r)
			require.Equal(t, io.EOF, err)
			require.Equal(t, testPlain, out.String()+rest)
			checkSticky(t, r, io.EOF)
		})
	}
}

func TestStreamReaderPipeDeadlines(t *testing.T) {
	for _, s := range testStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			// A pipe has no write buffer. Insert it between two wire segments
			// so its deadline can interrupt the read without a sender goroutine.
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			at := s.prefix + len(firstPayload)
			if s.algorithm != testCFB {
				at = s.firstEnd
			}
			src := io.MultiReader(bytes.NewReader(s.wire[:at]), a, bytes.NewReader(s.wire[at:]))
			r := s.reader(t, src)
			var one [1]byte
			n, err := r.Read(one[:])
			require.NoError(t, err)
			require.Equal(t, firstPayload[:1], string(one[:n]))
			require.NoError(t, a.SetReadDeadline(time.Unix(1, 0)))
			buffered, err := readUntilError(t, r)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.Equal(t, firstPayload[1:], buffered)
			repeatReadDeadline(t, a, r)
			require.NoError(t, b.Close())
			rest, err := readUntilError(t, r)
			require.Equal(t, io.EOF, err)
			require.Equal(t, lastPayload, rest)
			checkSticky(t, r, io.EOF)
		})
	}
}

type timeoutWriter struct {
	failAt int
	calls  int
}

func (w *timeoutWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.failAt {
		return 1, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

func TestStreamWriterTimeoutIsSticky(t *testing.T) {
	for _, s := range testStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			for _, failAt := range []int{1, 2} {
				dst := &timeoutWriter{failAt: failAt}
				var w io.Writer
				var err error
				p := []byte(testPlain)
				if s.algorithm == testCFB {
					w, err = NewWriter(dst, testAEADKey())
					// The IV shares the first write with the first chunk.
					p = make([]byte, maxWriteChunkSize+1)
				} else {
					w, err = NewAEADStreamWriter(dst, testAEADOptions(s.algorithm, 0))
				}
				require.NoError(t, err)
				_, err = w.Write(p)
				require.Equal(t, os.ErrDeadlineExceeded, err)
				n, err := w.Write([]byte("retry"))
				require.Zero(t, n)
				require.Equal(t, os.ErrDeadlineExceeded, err)
				require.Equal(t, failAt, dst.calls)
			}
		})
	}
}
