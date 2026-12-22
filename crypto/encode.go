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

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"fmt"
	"io"

	"golang.org/x/crypto/pbkdf2"

	"github.com/fatedier/golib/pool"
)

const maxWriteChunkSize = 32 * 1024

var DefaultSalt = "crypto"

// NewBlock derives the AES block used by the CFB stream constructors.
// The returned block can be shared by concurrent readers and writers.
func NewBlock(key []byte) (cipher.Block, error) {
	derived := pbkdf2.Key(key, []byte(DefaultSalt), 64, aes.BlockSize, sha1.New)
	return aes.NewCipher(derived)
}

func validateBlock(block cipher.Block) error {
	if block == nil {
		return fmt.Errorf("nil cipher block")
	}
	if size := block.BlockSize(); size != aes.BlockSize {
		return fmt.Errorf("invalid cipher block size %d, want %d", size, aes.BlockSize)
	}
	return nil
}

// NewWriter returns a new Writer that encrypts bytes to w.
func NewWriter(w io.Writer, key []byte) (*Writer, error) {
	block, err := NewBlock(key)
	if err != nil {
		return nil, err
	}
	return NewWriterWithBlock(w, block)
}

// NewWriterWithBlock encrypts bytes to w using a block from NewBlock and a fresh IV.
func NewWriterWithBlock(w io.Writer, block cipher.Block) (*Writer, error) {
	if err := validateBlock(block); err != nil {
		return nil, err
	}
	var iv [aes.BlockSize]byte
	if _, err := io.ReadFull(rand.Reader, iv[:]); err != nil {
		return nil, err
	}

	return &Writer{
		w:   w,
		enc: cipher.NewCFBEncrypter(block, iv[:]),
		iv:  iv,
	}, nil
}

// Writer encrypts bytes with AES-CFB. It is not safe for concurrent use.
// Once Write returns an error, the writer remembers it and returns the same
// error on subsequent calls.
type Writer struct {
	w      io.Writer
	enc    cipher.Stream
	iv     [aes.BlockSize]byte
	ivSent bool
	err    error
}

// Write satisfies the io.Writer interface.
func (w *Writer) Write(p []byte) (nRet int, errRet error) {
	if w.err != nil {
		return 0, w.err
	}

	if len(p) == 0 {
		return 0, nil
	}

	for len(p) > 0 {
		chunk := p[:min(len(p), maxWriteChunkSize)]
		prefix := 0
		if !w.ivSent {
			prefix = aes.BlockSize
		}
		need := prefix + len(chunk)
		buf := pool.GetBuf(need)
		if prefix > 0 {
			copy(buf[:aes.BlockSize], w.iv[:])
			w.ivSent = true
		}
		w.enc.XORKeyStream(buf[prefix:need], chunk)
		nw, err := writeFullCount(w.w, buf[:need])
		pool.PutBuf(buf)

		// Count only plaintext, even if the write stopped partway through the IV.
		nRet += min(max(0, nw-prefix), len(chunk))
		if err != nil {
			w.err = err
			return nRet, err
		}
		p = p[len(chunk):]
	}
	return nRet, nil
}

// Encode returns the IV followed by the AES-CFB ciphertext of s.
func Encode(s, key []byte) ([]byte, error) {
	block, err := NewBlock(key)
	if err != nil {
		return nil, err
	}

	var iv [aes.BlockSize]byte
	if _, err := io.ReadFull(rand.Reader, iv[:]); err != nil {
		return nil, err
	}

	ciphertext := make([]byte, aes.BlockSize+len(s))
	copy(ciphertext[:aes.BlockSize], iv[:])
	stream := cipher.NewCFBEncrypter(block, iv[:])
	stream.XORKeyStream(ciphertext[aes.BlockSize:], s)
	return ciphertext, nil
}
