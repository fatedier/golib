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
	"crypto/cipher"
	"errors"
	"io"
	"sync"

	"github.com/fatedier/golib/crypto"
	"github.com/fatedier/golib/pool"
)

// Join two io.ReadWriteCloser and do some operations.
func Join(c1 io.ReadWriteCloser, c2 io.ReadWriteCloser) (inCount int64, outCount int64, errors []error) {
	var wait sync.WaitGroup
	recordErrs := make([]error, 2)
	pipe := func(number int, to io.ReadWriteCloser, from io.ReadWriteCloser, count *int64) {
		defer wait.Done()
		defer to.Close()
		defer from.Close()

		buf := pool.GetBuf(32 * 1024)
		defer pool.PutBuf(buf)
		*count, recordErrs[number] = copyWithBuf(to, from, buf)
	}

	wait.Add(2)
	go pipe(0, c1, c2, &inCount)
	go pipe(1, c2, c1, &outCount)
	wait.Wait()

	for _, e := range recordErrs {
		if e != nil {
			errors = append(errors, e)
		}
	}
	return
}

var errInvalidWrite = errors.New("invalid write result")

// Use the supplied buffer even when a TCP connection implements WriteTo or ReadFrom.
func copyWithBuf(dst io.Writer, src io.Reader, buf []byte) (int64, error) {
	var written int64
	for {
		nr, readErr := src.Read(buf)
		if nr > 0 {
			nw, writeErr := dst.Write(buf[:nr])
			if nw < 0 || nw > nr {
				nw = 0
				if writeErr == nil {
					writeErr = errInvalidWrite
				}
			}
			written += int64(nw)
			if writeErr != nil {
				return written, writeErr
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				readErr = nil
			}
			return written, readErr
		}
	}
}

// WithEncryption wraps rwc in an AES-CFB stream, deriving one block for both directions.
func WithEncryption(rwc io.ReadWriteCloser, key []byte) (io.ReadWriteCloser, error) {
	block, err := crypto.NewBlock(key)
	if err != nil {
		return nil, err
	}
	return WithEncryptionBlock(rwc, block)
}

// WithEncryptionBlock wraps rwc using a block shared by both directions.
// The block must support concurrent use, as blocks from crypto.NewBlock do.
func WithEncryptionBlock(rwc io.ReadWriteCloser, block cipher.Block) (io.ReadWriteCloser, error) {
	w, err := crypto.NewWriterWithBlock(rwc, block)
	if err != nil {
		return nil, err
	}
	r, err := crypto.NewReaderWithBlock(rwc, block)
	if err != nil {
		return nil, err
	}
	return WrapReadWriteCloser(r, w, func() error {
		return rwc.Close()
	}), nil
}

func WithAEADEncryption(rwc io.ReadWriteCloser, opts crypto.AEADStreamOptions) (io.ReadWriteCloser, error) {
	w, err := crypto.NewAEADStreamWriter(rwc, opts)
	if err != nil {
		return nil, err
	}
	r, err := crypto.NewAEADStreamReader(rwc, opts)
	if err != nil {
		return nil, err
	}
	return WrapReadWriteCloser(r, w, func() error {
		return rwc.Close()
	}), nil
}

// WithCompression wraps a stream in unbuffered Snappy framing.
func WithCompression(rwc io.ReadWriteCloser) io.ReadWriteCloser {
	s := &compressionStream{codec: new(snappyCodec)}
	s.codec.reset(rwc)
	return WrapReadWriteCloser(s, s, func() error {
		// There is nothing to flush. Unblock any active Write before
		// taking its lock to close the writer.
		err := rwc.Close()
		s.writeMu.Lock()
		_ = s.codec.writer.Close()
		s.writeMu.Unlock()
		return err
	})
}

type snappyCodec struct {
	reader snappyReader
	writer snappyWriter
}

func (c *snappyCodec) reset(rw io.ReadWriter) {
	c.reader.Reset(rw)
	c.writer.Reset(rw)
}

var snappyPool = sync.Pool{New: func() any { return new(snappyCodec) }}

// WithCompressionFromPool borrows a Snappy reader and writer. Close only
// closes the transport. The optional recycle function waits for active I/O,
// so close a blocked stream first. After recycle, Read and Write return
// io.ErrClosedPipe. Calling recycle more than once is safe.
func WithCompressionFromPool(rwc io.ReadWriteCloser) (out io.ReadWriteCloser, recycle func()) {
	s := &compressionStream{codec: snappyPool.Get().(*snappyCodec)}
	s.codec.reset(rwc)
	return WrapReadWriteCloser(s, s, rwc.Close), sync.OnceFunc(func() {
		s.readMu.Lock()
		s.writeMu.Lock()
		codec := s.codec
		s.codec = nil
		s.writeMu.Unlock()
		s.readMu.Unlock()

		codec.reset(nil)
		snappyPool.Put(codec)
	})
}

// Only the codec is pooled. Keep the locks with the caller's handle so an
// old handle can never access another connection's buffers after recycle.
type compressionStream struct {
	readMu, writeMu sync.Mutex
	codec           *snappyCodec
}

func (s *compressionStream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.codec == nil {
		return 0, io.ErrClosedPipe
	}
	return s.codec.reader.Read(p)
}

func (s *compressionStream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.codec == nil {
		return 0, io.ErrClosedPipe
	}
	return s.codec.writer.Write(p)
}

type ReadWriteCloser struct {
	r       io.Reader
	w       io.Writer
	closeFn func() error

	closed bool
	mu     sync.Mutex
}

// closeFn will be called only once
func WrapReadWriteCloser(r io.Reader, w io.Writer, closeFn func() error) io.ReadWriteCloser {
	return &ReadWriteCloser{
		r:       r,
		w:       w,
		closeFn: closeFn,
		closed:  false,
	}
}

func (rwc *ReadWriteCloser) Read(p []byte) (n int, err error) {
	return rwc.r.Read(p)
}

func (rwc *ReadWriteCloser) Write(p []byte) (n int, err error) {
	return rwc.w.Write(p)
}

func (rwc *ReadWriteCloser) Close() error {
	rwc.mu.Lock()
	if rwc.closed {
		rwc.mu.Unlock()
		return nil
	}
	rwc.closed = true
	rwc.mu.Unlock()

	if rwc.closeFn != nil {
		return rwc.closeFn()
	}
	return nil
}
