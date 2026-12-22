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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"testing"

	"github.com/golang/snappy"
	"github.com/stretchr/testify/require"
)

type flushWriter struct{ *snappy.Writer }

func (w flushWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil {
		err = w.Flush()
	}
	return n, err
}

var writerOptions = []struct {
	name string
	new  func(io.Writer) io.WriteCloser
}{
	{"NewWriter", func(dst io.Writer) io.WriteCloser { return snappy.NewWriter(dst) }},
	{"BufferedFlush", func(dst io.Writer) io.WriteCloser { return flushWriter{snappy.NewBufferedWriter(dst)} }},
	{"Framing", func(dst io.Writer) io.WriteCloser { return &snappyWriter{dst: dst} }},
}

func testData(n int, raw bool) []byte {
	data := make([]byte, n)
	if raw {
		_, _ = rand.NewChaCha8([32]byte{}).Read(data)
	} else {
		for i := range data {
			data[i] = byte(i % 7)
		}
	}
	return data
}

// Use the reference writer for fixtures, independently of our framing code.
func referenceStream(t testing.TB, parts ...[]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := snappy.NewWriter(&buf)
	for _, p := range parts {
		n, err := w.Write(p)
		require.NoError(t, err)
		require.Equal(t, len(p), n)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func chunkHeader(kind byte, size int) []byte {
	return []byte{kind, byte(size), byte(size >> 8), byte(size >> 16)}
}

func chunk(kind byte, body []byte) []byte {
	return append(chunkHeader(kind, len(body)), body...)
}

func joinBytes(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func checkStream(t *testing.T, r io.Reader, want []byte, terminal error) {
	t.Helper()
	got, err := io.ReadAll(r)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes, want %d, read error %v", len(got), len(want), err)
	}
	if terminal == io.EOF {
		require.NoError(t, err)
	} else {
		require.Equal(t, terminal, err)
	}
	for range 2 {
		n, err := r.Read(make([]byte, 1))
		require.Zero(t, n)
		require.Equal(t, terminal, err)
	}
}

func TestSnappyInterop(t *testing.T) {
	parts := [][]byte{
		nil,
		{},
		[]byte("hello"), testData(65536, false), testData(65537, true),
		testData(2<<20+7, false), testData(2<<20+19, true),
	}
	want := joinBytes(parts...)
	wire := referenceStream(t, parts...)
	for _, option := range writerOptions {
		t.Run(option.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := option.new(&buf)
			for _, p := range parts {
				n, err := w.Write(p)
				require.NoError(t, err)
				require.Equal(t, len(p), n)
				if len(p) == 0 {
					require.Zero(t, buf.Len())
				}
			}
			require.NoError(t, w.Close())
			require.True(t, bytes.Equal(wire, buf.Bytes()), "wire bytes differ")
			checkStream(t, snappy.NewReader(bytes.NewReader(buf.Bytes())), want, io.EOF)
			checkStream(t, &snappyReader{src: bytes.NewReader(buf.Bytes())}, want, io.EOF)
		})
	}

	// Also allow the buffered writer to coalesce writes until Close.
	var buf bytes.Buffer
	w := snappy.NewBufferedWriter(&buf)
	for _, p := range parts {
		_, err := w.Write(p)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	checkStream(t, &snappyReader{src: &buf}, want, io.EOF)
}

func TestSnappyChunks(t *testing.T) {
	raw := []byte("123456789")
	compressible := testData(512, false)
	a, b := referenceStream(t, raw), referenceStream(t, compressible)
	require.Equal(t, []byte(streamID), a[:10])
	require.Equal(t, byte(0x01), a[10])
	// CRC32C("123456789") = 0xe3069283, masked and stored little endian.
	require.Equal(t, []byte{0xe5, 0xb0, 0x8a, 0xc7}, a[14:18])
	require.Equal(t, byte(0x00), b[10])

	wire := joinBytes(a, chunk(0x01, []byte{0xd8, 0xea, 0x82, 0xa2}),
		chunk(0x00, []byte{0xd8, 0xea, 0x82, 0xa2, 0}), chunk(0xfe, nil))
	for kind := 0x80; kind <= 0xfe; kind++ {
		wire = append(wire, chunk(byte(kind), []byte("skip"))...)
	}
	wire = append(wire, b...) // Includes the repeated stream identifier.
	for _, r := range []io.Reader{snappy.NewReader(bytes.NewReader(wire)), &snappyReader{src: bytes.NewReader(wire)}} {
		checkStream(t, r, joinBytes(raw, compressible), io.EOF)
	}
}

func TestSnappyEmptyRead(t *testing.T) {
	for _, p := range [][]byte{nil, {}} {
		wire := referenceStream(t, []byte("ok"))
		src := bytes.NewReader(wire)
		r := &snappyReader{src: src}
		n, err := r.Read(p)
		require.NoError(t, err)
		require.Zero(t, n)
		require.Equal(t, len(wire), src.Len())
		b, err := r.ReadByte()
		require.NoError(t, err)
		require.Equal(t, byte('o'), b)
		checkStream(t, r, []byte("k"), io.EOF)
		_, err = r.Read(p)
		require.ErrorIs(t, err, io.EOF)

		// v0.0.4 eagerly fills its decoded buffer even for an empty read.
		src.Reset(wire)
		ref := snappy.NewReader(src)
		n, err = ref.Read(p)
		require.NoError(t, err)
		require.Zero(t, n)
		require.Zero(t, src.Len())
		checkStream(t, ref, []byte("ok"), io.EOF)
	}
}

// emptyReader returns (0, nil) a fixed number of times before EOF.
type emptyReader struct{ remaining int }

func (r *emptyReader) Read([]byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	r.remaining--
	return 0, nil
}

func TestSnappyConsecutiveEmptyReads(t *testing.T) {
	plain := []byte("ok")
	wire := referenceStream(t, plain)

	t.Run("Sticky", func(t *testing.T) {
		empty := &emptyReader{100}
		data := bytes.NewReader(wire)
		r := &snappyReader{src: io.MultiReader(empty, data)}
		checkStream(t, r, nil, io.ErrNoProgress)
		require.Zero(t, empty.remaining)
		require.Equal(t, len(wire), data.Len())
	})

	t.Run("Progress", func(t *testing.T) {
		// A single byte of the header breaks the streak within the same fill.
		r := &snappyReader{src: io.MultiReader(
			&emptyReader{99}, bytes.NewReader(wire[:1]),
			&emptyReader{99}, bytes.NewReader(wire[1:]),
		)}
		checkStream(t, r, plain, io.EOF)
	})

	t.Run("Timeout", func(t *testing.T) {
		r := &snappyReader{src: io.MultiReader(
			&emptyReader{99}, splitAt(nil, 0, os.ErrDeadlineExceeded, false),
			&emptyReader{99}, bytes.NewReader(wire),
		)}
		_, err := r.ReadByte()
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		checkStream(t, r, plain, io.EOF)
	})

	t.Run("Reset", func(t *testing.T) {
		r := &snappyReader{src: io.MultiReader(bytes.NewReader(wire[:1]), &emptyReader{100})}
		checkStream(t, r, nil, io.ErrNoProgress)
		r.Reset(io.MultiReader(&emptyReader{99}, bytes.NewReader(wire)))
		checkStream(t, r, plain, io.EOF)
	})
}

// splitReader delivers one error at an exact wire offset. With together set,
// the last positive read of the prefix returns the error alongside its data.
type splitReader struct {
	prefix, suffix *bytes.Reader
	fault          error
	together       bool
}

func splitAt(wire []byte, at int, err error, together bool) *splitReader {
	return &splitReader{bytes.NewReader(wire[:at]), bytes.NewReader(wire[at:]), err, together}
}

func (s *splitReader) Read(p []byte) (int, error) {
	if s.fault == nil {
		return s.suffix.Read(p)
	}
	var n int
	if s.prefix.Len() != 0 {
		n, _ = s.prefix.Read(p)
		if !s.together || s.prefix.Len() != 0 {
			return n, nil
		}
	}
	err := s.fault
	s.fault = nil
	return n, err
}

type networkError bool

func (e networkError) Error() string   { return "network error" }
func (e networkError) Temporary() bool { return true }
func (e networkError) Timeout() bool   { return bool(e) }

func mixedStream(t testing.TB) (wire, plain []byte) {
	t.Helper()
	a, b := []byte("raw"), testData(256, false)
	wire = joinBytes(referenceStream(t, a), chunk(0x80, []byte("skip")),
		chunk(0xfe, []byte("padding")), referenceStream(t, b, a))
	return wire, joinBytes(a, b, a)
}

func checkResume(t *testing.T, r *snappyReader, wire, plain []byte, at int, fault error, together bool) {
	t.Helper()
	r.Reset(splitAt(wire, at, fault, together))
	first, err := io.ReadAll(r)
	require.Equalf(t, fault, err, "offset %d, together %t", at, together)
	require.NoError(t, r.err)
	rest, err := io.ReadAll(r)
	require.NoErrorf(t, err, "offset %d, together %t", at, together)
	require.Equalf(t, plain, append(first, rest...), "offset %d, together %t", at, together)
}

func TestSnappyEverySplit(t *testing.T) {
	wire, plain := mixedStream(t)
	var r snappyReader
	// Every byte covers both identifiers, all headers, both CRCs, payloads,
	// padding, skippable data and every boundary, including a full final read.
	for at := 0; at <= len(wire); at++ {
		prefix, terminal := io.ReadAll(snappy.NewReader(bytes.NewReader(wire[:at])))
		if terminal == nil {
			terminal = io.EOF
		}
		for _, together := range []bool{false, true} {
			checkResume(t, &r, wire, plain, at, os.ErrDeadlineExceeded, together)
			// The suffix is still available: a lost EOF would silently read it.
			r.Reset(splitAt(wire, at, io.EOF, together))
			checkStream(t, &r, prefix, terminal)
			if terminal == snappy.ErrCorrupt {
				r.Reset(splitAt(wire, at, io.ErrUnexpectedEOF, together))
				checkStream(t, &r, prefix, terminal)
			}
		}
	}
}

func TestSnappyReadErrors(t *testing.T) {
	wire, plain := mixedStream(t)
	// v0.0.4 latches the timeout even though the rest of the stream is ready.
	ref := snappy.NewReader(splitAt(wire, 16, os.ErrDeadlineExceeded, false))
	checkStream(t, ref, nil, os.ErrDeadlineExceeded)

	var r snappyReader
	for _, err := range []error{
		networkError(true), fmt.Errorf("wrap: %w", networkError(true)),
		os.ErrDeadlineExceeded, fmt.Errorf("wrap: %w", os.ErrDeadlineExceeded),
	} {
		for _, together := range []bool{false, true} {
			checkResume(t, &r, wire, plain, 16, err, together)
		}
	}
	for _, err := range []error{
		net.ErrClosed, errors.New("timeout"), networkError(false), fmt.Errorf("wrap: %w", networkError(false)),
	} {
		for _, together := range []bool{false, true} {
			r.Reset(splitAt(wire, 16, err, together))
			checkStream(t, &r, nil, err)
			require.Equal(t, err, r.err)
			r.Reset(splitAt(wire, len(wire), err, together))
			checkStream(t, &r, plain, err)
		}
	}
	r.Reset(splitAt(wire, 7, networkError(true), true))
	_, err := r.ReadByte()
	require.Equal(t, networkError(true), err)
	for _, want := range plain {
		got, err := r.ReadByte()
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	_, err = r.ReadByte()
	require.ErrorIs(t, err, io.EOF)
}

func TestSnappyLargeSkips(t *testing.T) {
	const limit = 76494
	var r snappyReader
	out := []byte("after")
	tail := referenceStream(t, out)[10:]
	for _, kind := range []byte{0x80, 0xfd, 0xfe} {
		for _, size := range []int{limit, limit + 1, 2*limit + 9, 1<<24 - 1} {
			wire := joinBytes([]byte(streamID), chunkHeader(kind, size), make([]byte, size), tail)
			r.Reset(bytes.NewReader(wire))
			checkStream(t, &r, out, io.EOF)
			require.Equal(t, limit, cap(r.buf))
			ref := snappy.NewReader(bytes.NewReader(wire))
			if size > limit {
				// v0.0.4 checks size before dispatching even padding.
				checkStream(t, ref, nil, snappy.ErrUnsupported)
			} else {
				checkStream(t, ref, out, io.EOF)
			}
			if size == 2*limit+9 {
				for _, at := range []int{1, limit, limit + 3, 2 * limit, size} {
					for _, together := range []bool{false, true} {
						checkResume(t, &r, wire, out, 14+at, networkError(true), together)
					}
				}
				r.Reset(bytes.NewReader(wire[:14+limit]))
				checkStream(t, &r, nil, snappy.ErrCorrupt)
			}
		}
	}
}

func TestSnappyTerminalErrors(t *testing.T) {
	id := []byte(streamID)
	badRaw := referenceStream(t, []byte("abc"))
	badRaw[14] ^= 1
	badCompressed := referenceStream(t, testData(512, false))
	badCompressed[14] ^= 1

	compare := func(t *testing.T, wire []byte, want error) {
		t.Helper()
		checkStream(t, snappy.NewReader(bytes.NewReader(wire)), nil, want)
		r := &snappyReader{src: bytes.NewReader(wire)}
		checkStream(t, r, nil, want)
		require.Equal(t, want, r.err)
	}
	for _, tc := range []struct {
		name string
		wire []byte
		want error
	}{
		{"Empty", nil, io.EOF},
		{"Boundary", id, io.EOF},
		{"MissingID", badRaw[10:], snappy.ErrCorrupt},
		{"SkipBeforeID", chunk(0x80, nil), snappy.ErrCorrupt},
		{"BadMagic", chunk(0xff, []byte("Snappy")), snappy.ErrCorrupt},
		{"BadSecondID", joinBytes(id, chunk(0xff, []byte("broken"))), snappy.ErrCorrupt},
		{"BadIDSize", chunk(0xff, []byte("short")), snappy.ErrCorrupt},
		{"BadRawCRC", badRaw, snappy.ErrCorrupt},
		{"BadCompressedCRC", badCompressed, snappy.ErrCorrupt},
		{"ShortRawCRC", joinBytes(id, chunk(1, []byte{1, 2, 3})), snappy.ErrCorrupt},
		{"ShortCompressedCRC", joinBytes(id, chunk(0, nil)), snappy.ErrCorrupt},
		{"Block", joinBytes(id, chunk(0, []byte{0, 0, 0, 0, 1, 0})), snappy.ErrCorrupt},
		{"Varint", joinBytes(id, chunk(0, []byte{0, 0, 0, 0, 0x80})), snappy.ErrCorrupt},
		{"DecodedSize", joinBytes(id, chunk(0, []byte{0, 0, 0, 0, 0x81, 0x80, 4})), snappy.ErrCorrupt},
		{"RawSize", joinBytes(id, chunk(1, make([]byte, 65541))), snappy.ErrCorrupt},
		{"OversizedRaw", joinBytes(id, chunkHeader(1, 76495)), snappy.ErrUnsupported},
		{"OversizedCompressed", joinBytes(id, chunkHeader(0, 76495)), snappy.ErrUnsupported},
		{"OversizedID", chunkHeader(0xff, 76495), snappy.ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) { compare(t, tc.wire, tc.want) })
	}
	for kind := 0x02; kind <= 0x7f; kind++ {
		compare(t, joinBytes(id, chunkHeader(byte(kind), 10)), snappy.ErrUnsupported)
	}
}

// fuzzSource splits the wire into small reads. Each injection returns a
// timeout with data, then one without data. The final bytes carry EOF.
type fuzzSource struct {
	wire          []byte
	step, cadence int
	reads         int
	timeout       bool
}

func (s *fuzzSource) Read(p []byte) (int, error) {
	if s.timeout {
		s.timeout = false
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(p, s.wire[:min(s.step, len(s.wire))])
	s.wire = s.wire[n:]
	s.reads++
	if len(s.wire) == 0 {
		return n, io.EOF
	}
	if s.cadence > 0 && s.reads%s.cadence == 0 {
		s.timeout = true
		return n, os.ErrDeadlineExceeded
	}
	return n, nil
}

func fuzzReference(ref *snappy.Reader, wire []byte) ([]byte, error) {
	src := bytes.NewReader(wire)
	ref.Reset(src)
	var decoded bytes.Buffer
	for {
		_, err := decoded.ReadFrom(ref)
		if err == nil {
			return decoded.Bytes(), io.EOF
		}
		if err != snappy.ErrUnsupported {
			// The framing reader treats all malformed blocks as corrupt,
			// including decoded lengths that overflow int on 32-bit targets.
			return decoded.Bytes(), snappy.ErrCorrupt
		}
		// v0.0.4 stops immediately after the header of an oversized
		// skippable chunk. Skip only that body and resume the reference
		// reader at the next header with a fresh stream identifier.
		pos := len(wire) - src.Len()
		h := wire[pos-headerSize : pos]
		size := int(binary.LittleEndian.Uint32(h) >> 8)
		if h[0] < 0x80 || h[0] == identifierChunk || size <= 76494 {
			return decoded.Bytes(), err
		}
		if size > src.Len() {
			return decoded.Bytes(), snappy.ErrCorrupt
		}
		src.Reset(wire[pos+size:])
		ref.Reset(io.MultiReader(bytes.NewReader([]byte(streamID)), src))
	}
}

func FuzzSnappyReader(f *testing.F) {
	id := []byte(streamID)
	raw := referenceStream(f, []byte("raw"))
	compressed := referenceStream(f, testData(512, false))
	badCRC := bytes.Clone(compressed)
	badCRC[len(id)+headerSize] ^= 1
	mixed, _ := mixedStream(f)
	for i, seed := range [][]byte{
		{},
		id,
		raw,
		compressed,
		mixed,
		joinBytes(raw, compressed),
		referenceStream(f, []byte("first"), testData(1024, false), []byte("last")),
		joinBytes(id, chunk(0xfe, nil), chunk(0x80, []byte("skip")), chunk(0xfd, []byte("more")), raw[len(id):]),
		id[:3],
		chunk(0xff, []byte("broken")),
		joinBytes(id, chunkHeader(1, 3)),
		badCRC,
		joinBytes(id, chunk(0, []byte{0, 0, 0, 0, 1, 0})),
		joinBytes(id, chunkHeader(0x02, 0)),
		joinBytes(id, chunkHeader(0x7f, 1)),
		joinBytes(id, chunkHeader(0xfe, 1<<24-1)),
	} {
		f.Add(seed, uint16(1+i%5), uint16(1+i%11), uint8(i%4))
	}
	f.Add(joinBytes(raw, chunk(0x80, make([]byte, 76495)), compressed), uint16(2048), uint16(1024), uint8(2))

	f.Fuzz(func(t *testing.T, input []byte, step, dstSize uint16, cadence uint8) {
		dst := make([]byte, max(1, int(dstSize)))
		ref := snappy.NewReader(nil)
		var r snappyReader
		check := func(wire []byte, generated bool) {
			t.Helper()
			want, terminal := fuzzReference(ref, wire)
			if generated && terminal != io.EOF {
				t.Fatalf("generated stream rejected by reference reader: %v", terminal)
			}
			src := &fuzzSource{wire: wire, step: max(1, int(step)), cadence: int(cadence)}
			r.Reset(src)
			// Only v0.0.4 eagerly reads the transport for an empty destination.
			for _, empty := range [][]byte{nil, {}} {
				if n, err := r.Read(empty); n != 0 || err != nil || src.reads != 0 {
					t.Fatalf("empty read returned (%d, %v) after %d source reads", n, err, src.reads)
				}
			}

			// At most two timeouts per wire byte, one read per decoded byte
			// and a final read for the terminal error.
			for range 2*len(wire) + len(want) + 1 {
				n, err := r.Read(dst)
				if n > len(want) || !bytes.Equal(dst[:n], want[:n]) {
					t.Fatalf("decoded output differs with %d bytes remaining", len(want))
				}
				want = want[n:]
				if err == os.ErrDeadlineExceeded {
					continue
				}
				if err != nil {
					if len(want) != 0 || err != terminal {
						t.Fatalf("got %v with %d bytes remaining, want %v", err, len(want), terminal)
					}
					return
				}
				if n == 0 {
					t.Fatal("non-empty read made no progress")
				}
			}
			t.Fatal("exceeded read step limit")
		}

		check(input, false)
		// Force both chunk types regardless of how well the input compresses.
		data := input[:min(len(input), blockSize)]
		crc := binary.LittleEndian.AppendUint32(nil, maskedCRC(data))
		check(joinBytes(id,
			chunk(compressedChunk, append(crc, snappy.Encode(nil, data)...)),
			chunk(uncompressedChunk, append(crc, data...))), true)
	})
}
