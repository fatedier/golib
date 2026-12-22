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
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(p []byte) (int, error) { return f(p) }

func TestCFBWireCompatibility(t *testing.T) {
	key := []byte("stream key")
	for _, size := range []int{1, 15, 16, 17, 32752, 32753, 32768, 100 * 1024} {
		t.Run(fmt.Sprintf("%dB", size), func(t *testing.T) {
			plain := bytes.Repeat([]byte("0123456789abcdef"), (size+15)/16)[:size]
			p := bytes.Clone(plain)
			var wire bytes.Buffer
			var writes []int
			w, err := NewWriter(writeFunc(func(b []byte) (int, error) {
				writes = append(writes, len(b))
				return wire.Write(b)
			}), key)
			require.NoError(t, err)

			for _, empty := range [][]byte{nil, {}} {
				n, err := w.Write(empty)
				require.NoError(t, err)
				require.Zero(t, n)
				require.Empty(t, writes)
			}
			n, err := w.Write(p)
			require.NoError(t, err)
			require.Equal(t, size, n)
			require.Equal(t, plain, p)
			if size <= 32<<10 {
				require.Equal(t, []int{aes.BlockSize + size}, writes)
			} else {
				require.Equal(t, []int{aes.BlockSize + 32<<10, 32 << 10, 32 << 10, 4 << 10}, writes)
			}
			require.Equal(t, w.iv[:], wire.Bytes()[:aes.BlockSize])
			got, err := Decode(wire.Bytes(), key)
			require.NoError(t, err)
			require.Equal(t, plain, got)

			encoded, err := Encode(p, key)
			require.NoError(t, err)
			require.Equal(t, plain, p)
			got, err = io.ReadAll(NewReader(bytes.NewReader(encoded), key))
			require.NoError(t, err)
			require.Equal(t, plain, got)
		})
	}
}

func TestWriterShortWrites(t *testing.T) {
	key := []byte("stream key")
	block, err := NewBlock(key)
	require.NoError(t, err)
	var dst shortWriter
	w, err := NewWriterWithBlock(&dst, block)
	require.NoError(t, err)
	want := bytes.Repeat([]byte(testPlain), 1024)
	p := bytes.Clone(want)
	for _, part := range [][]byte{p[:1], p[1:17], p[17:]} {
		n, err := w.Write(part)
		require.NoError(t, err)
		require.Equal(t, len(part), n)
	}
	require.Equal(t, want, p)
	require.Equal(t, aes.BlockSize+len(p), dst.Len())
	got, err := Decode(dst.Bytes(), key)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestWriterErrors(t *testing.T) {
	const firstChunk = aes.BlockSize + 32<<10
	const partial = aes.BlockSize + 3
	failed := errors.New("write failed")
	for _, tc := range []struct {
		name    string
		before  int // Optional successful write before the failing call.
		n       int
		err     error
		want    int
		invalid bool
	}{
		{"no progress", 0, 0, nil, 0, false},
		{"short then no progress", partial, 0, nil, 3, false},
		{"partial IV", 0, 7, failed, 0, false},
		{"complete IV", 0, aes.BlockSize, failed, 0, false},
		{"partial ciphertext", 0, partial, failed, 3, false},
		{"short then failure", partial, 2, failed, 5, false},
		{"second chunk", firstChunk, 7, failed, 32<<10 + 7, false},
		{"last byte", firstChunk, 20, failed, 32<<10 + 20, false},
		{"negative", partial, -1, nil, 3, true},
		{"negative with error", partial, -1, failed, 3, true},
		{"exceeds remaining", partial, firstChunk - partial + 1, nil, 3, true},
		{"exceeds remaining with error", partial, firstChunk - partial + 1, failed, 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			dst := writeFunc(func(p []byte) (int, error) {
				calls++
				if calls == 1 && tc.before > 0 {
					return tc.before, nil
				}
				return tc.n, tc.err
			})
			w, err := NewWriter(dst, []byte("stream key"))
			require.NoError(t, err)
			want := bytes.Repeat([]byte{0x5a}, 32<<10+20)
			p := bytes.Clone(want)
			n, err := w.Write(p)
			require.Equal(t, tc.want, n)
			require.Equal(t, want, p)
			if tc.invalid {
				require.ErrorContains(t, err, "invalid write count")
			}
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			} else if !tc.invalid {
				require.ErrorIs(t, err, io.ErrShortWrite)
			}

			beforeRetry := calls
			for _, retry := range [][]byte{nil, {}, p} {
				n, retryErr := w.Write(retry)
				require.Zero(t, n)
				require.Same(t, err, retryErr)
				require.Equal(t, beforeRetry, calls)
			}
		})
	}
}

type smallBlock struct{ cipher.Block }

func (smallBlock) BlockSize() int { return 8 }

func TestInvalidBlock(t *testing.T) {
	for _, block := range []cipher.Block{nil, smallBlock{}} {
		w, err := NewWriterWithBlock(io.Discard, block)
		require.ErrorContains(t, err, "block")
		require.Nil(t, w)
		r, err := NewReaderWithBlock(bytes.NewReader(nil), block)
		require.ErrorContains(t, err, "block")
		require.Nil(t, r)
	}
}
