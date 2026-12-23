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
	"fmt"
	"io"
)

// NewReader returns a new Reader that decrypts bytes from r.
func NewReader(r io.Reader, key []byte) *Reader {
	block, err := NewBlock(key)
	return &Reader{r: r, block: block, err: err}
}

// NewReaderWithBlock decrypts bytes from r using a block from NewBlock.
func NewReaderWithBlock(r io.Reader, block cipher.Block) (*Reader, error) {
	if err := validateBlock(block); err != nil {
		return nil, err
	}
	return &Reader{r: r, block: block}, nil
}

// Reader decrypts bytes with AES-CFB. It is not safe for concurrent use.
// Read timeouts are recoverable. Other errors are terminal.
type Reader struct {
	r          io.Reader
	dec        cipher.Stream
	block      cipher.Block
	iv         [aes.BlockSize]byte
	ivOffset   int
	pendingErr error
	emptyReads emptyReadCount
	err        error
}

// Read satisfies the io.Reader interface.
func (r *Reader) Read(p []byte) (nRet int, errRet error) {
	if len(p) == 0 || r.err != nil {
		return 0, r.err
	}

	if r.dec == nil {
		if err := readField(r.r, r.iv[:], &r.ivOffset, &r.pendingErr); err != nil {
			if !isReadTimeout(err) {
				r.err = err
			}
			return 0, err
		}

		r.dec = cipher.NewCFBDecrypter(r.block, r.iv[:])
	}

	if r.pendingErr != nil {
		r.err = r.pendingErr
		return 0, r.err
	}
	nRet, errRet = r.r.Read(p)
	if nRet > 0 {
		r.dec.XORKeyStream(p[:nRet], p[:nRet])
	}
	// Body reads pass through individually, so count empty reads across calls.
	errRet = r.emptyReads.record(nRet, errRet)
	if errRet != nil && !isReadTimeout(errRet) {
		r.err = errRet
	}
	return
}

// Decode decrypts the IV-prefixed AES-CFB ciphertext in s in place.
func Decode(s, key []byte) ([]byte, error) {
	block, err := NewBlock(key)
	if err != nil {
		return nil, err
	}

	if len(s) < aes.BlockSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	iv := s[:aes.BlockSize]
	s = s[aes.BlockSize:]

	stream := cipher.NewCFBDecrypter(block, iv)
	stream.XORKeyStream(s, s)
	return s, nil
}
