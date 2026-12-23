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
	"crypto/cipher"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/golib/crypto"
)

type smallBlock struct{ cipher.Block }

func (smallBlock) BlockSize() int { return 8 }

func TestWithEncryptionBlockInvalidBlock(t *testing.T) {
	for _, block := range []cipher.Block{nil, smallBlock{}} {
		c, err := WithEncryptionBlock(WrapReadWriteCloser(nil, io.Discard, nil), block)
		require.ErrorContains(t, err, "block")
		require.Nil(t, c)
	}
}

func TestWithEncryptionBlockFullDuplex(t *testing.T) {
	block, err := crypto.NewBlock([]byte("stream key"))
	require.NoError(t, err)
	a, b := connectionPair(t, false)
	left, err := WithEncryptionBlock(a, block)
	require.NoError(t, err)
	right, err := WithEncryptionBlock(b, block)
	require.NoError(t, err)

	// All four streams share one block, with independent IVs and CFB state.
	request := bytes.Repeat([]byte("request"), 10000)
	reply := bytes.Repeat([]byte("reply"), 9000)
	sent := startWrite(left, request)
	replied := startWrite(right, reply)
	for _, tc := range []struct {
		r    io.Reader
		want []byte
		done <-chan writeResult
	}{
		{right, request, sent},
		{left, reply, replied},
	} {
		got := make([]byte, len(tc.want))
		_, err := io.ReadFull(tc.r, got)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
		result := <-tc.done
		require.NoError(t, result.err)
		require.Equal(t, len(tc.want), result.n)
	}
}

func TestWithEncryptionConcurrentClose(t *testing.T) {
	key := []byte("stream key")
	block, err := crypto.NewBlock(key)
	require.NoError(t, err)
	for _, name := range []string{"WithEncryption", "WithEncryptionBlock"} {
		t.Run(name, func(t *testing.T) {
			a, _ := connectionPair(t, false)
			transport := &blockingConn{Conn: a, writing: make(chan struct{})}
			var c io.ReadWriteCloser
			var err error
			if name == "WithEncryptionBlock" {
				c, err = WithEncryptionBlock(transport, block)
			} else {
				c, err = WithEncryption(transport, key)
			}
			require.NoError(t, err)
			done := startWrite(c, []byte("blocked"))
			<-transport.writing
			require.NoError(t, c.Close())
			result := <-done
			require.Zero(t, result.n)
			require.ErrorIs(t, result.err, io.ErrClosedPipe)
		})
	}
}
