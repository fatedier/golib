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
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Each scheduled timeout accompanies data, then repeats without data.
// The last read can carry EOF instead, including at a phase boundary.
type fuzzSource struct {
	wire          []byte
	step, cadence int
	reads         int
	timeout       bool
	finalEOF      bool
}

func (s *fuzzSource) Read(p []byte) (int, error) {
	if s.timeout {
		s.timeout = false
		return 0, os.ErrDeadlineExceeded
	}
	if len(s.wire) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.wire[:min(s.step, len(s.wire))])
	s.wire = s.wire[n:]
	s.reads++
	if s.finalEOF && len(s.wire) == 0 {
		return n, io.EOF
	}
	if s.cadence > 0 && s.reads%s.cadence == 0 {
		s.timeout = true
		return n, os.ErrDeadlineExceeded
	}
	return n, nil
}

func checkFuzzReader(t *testing.T, r io.Reader, wireLen int, dstSize uint8, want []byte, terminal error) {
	t.Helper()
	dst := make([]byte, max(1, int(dstSize)))
	// At most two timeouts per wire byte, one read per plaintext byte
	// and one final read for the terminal error.
	for range 2*wireLen + len(want) + 1 {
		n, err := r.Read(dst)
		if n > len(want) || !bytes.Equal(dst[:n], want[:n]) {
			t.Fatalf("plaintext mismatch with %d bytes remaining", len(want))
		}
		want = want[n:]
		if err == os.ErrDeadlineExceeded {
			continue
		}
		if err != nil {
			require.Empty(t, want)
			require.Equal(t, terminal, err)
			checkSticky(t, r, err)
			return
		}
		if n == 0 {
			t.Fatal("non-empty read made no progress")
		}
	}
	t.Fatal("exceeded read limit")
}

func FuzzCryptoReader(f *testing.F) {
	wire, err := Encode([]byte(testPlain), testAEADKey())
	require.NoError(f, err)
	for i, seed := range [][]byte{
		{},
		wire[:1], wire[:aes.BlockSize-1], wire[:aes.BlockSize], wire[:aes.BlockSize+1],
		wire, bytes.Repeat([]byte{0xff}, 128),
	} {
		f.Add(seed, uint8(1+i), uint8(1+i%3), uint8(i%3), i%2 == 0)
	}
	f.Add(wire, uint8(1), uint8(1), uint8(1), false)

	f.Fuzz(func(t *testing.T, input []byte, step, dstSize, cadence uint8, finalEOF bool) {
		key := testAEADKey()
		check := func(wire, want []byte, terminal error) {
			t.Helper()
			src := &fuzzSource{wire: wire, step: max(1, int(step)), cadence: int(cadence), finalEOF: finalEOF}
			checkFuzzReader(t, NewReader(src, key), len(wire), dstSize, want, terminal)
		}

		// Every CFB stream with a full IV can be decoded in one shot.
		switch {
		case len(input) == 0:
			check(input, nil, io.EOF)
		case len(input) < aes.BlockSize:
			check(input, nil, io.ErrUnexpectedEOF)
		default:
			want, err := Decode(bytes.Clone(input), key)
			require.NoError(t, err)
			check(input, want, io.EOF)
		}
		wire, err := Encode(input, key)
		require.NoError(t, err)
		check(wire, input, io.EOF)
	})
}

func FuzzAEADStreamReader(f *testing.F) {
	for _, s := range testAEADStreams(f) {
		wire := s.wire
		tampered := bytes.Clone(wire)
		tampered[len(tampered)-1] ^= 1
		short := bytes.Clone(wire)
		binary.BigEndian.PutUint32(short[s.prefix:], 1)
		long := bytes.Clone(wire)
		binary.BigEndian.PutUint32(long[s.prefix:], ^uint32(0))
		xchacha := s.algorithm == AEADAlgorithmXChaCha20Poly1305
		for i, seed := range [][]byte{
			{},
			wire[:1], wire[:s.prefix], wire[:s.prefix+1], wire[:s.prefix+aeadFrameHeaderSize],
			wire[:s.firstEnd], wire[:s.emptyEnd], wire[:len(wire)-1], wire, tampered, short, long,
		} {
			f.Add(seed, uint8(1+i), uint8(1+i%5), uint8(i%4), i%2 == 0, xchacha)
		}
		f.Add(wire, uint8(1), uint8(1), uint8(1), false, xchacha)
	}

	f.Fuzz(func(t *testing.T, input []byte, step, dstSize, cadence uint8, finalEOF, xchacha bool) {
		algorithm := AEADAlgorithmAES256GCM
		if xchacha {
			algorithm = AEADAlgorithmXChaCha20Poly1305
		}
		opts := testAEADOptions(algorithm, 64)
		check := func(wire, want []byte, terminal error) {
			t.Helper()
			src := &fuzzSource{wire: wire, step: max(1, int(step)), cadence: int(cadence), finalEOF: finalEOF}
			r, err := NewAEADStreamReader(src, opts)
			require.NoError(t, err)
			checkFuzzReader(t, r, len(wire), dstSize, want, terminal)
		}

		// Compare arbitrary wire bytes, including malformed frames, with
		// uninterrupted reads. Preserve the authenticated prefix on error.
		ref, err := NewAEADStreamReader(bytes.NewReader(input), opts)
		require.NoError(t, err)
		want, terminal := io.ReadAll(ref)
		if terminal == nil {
			terminal = io.EOF
		}
		check(input, want, terminal)

		// Mutations rarely authenticate. Also exercise a valid stream on
		// every iteration, including an empty frame between writes.
		var wire bytes.Buffer
		w, err := NewAEADStreamWriter(&wire, opts)
		require.NoError(t, err)
		_, err = w.Write(input[:len(input)/2])
		require.NoError(t, err)
		require.NoError(t, w.writeFrame(nil))
		_, err = w.Write(input[len(input)/2:])
		require.NoError(t, err)
		check(wire.Bytes(), input, io.EOF)
	})
}
