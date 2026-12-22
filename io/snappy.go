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
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math/bits"
	"net"
	"os"

	"github.com/golang/snappy"
)

// Snappy framing format: https://github.com/google/snappy/blob/main/framing_format.txt
const (
	streamID   = "\xff\x06\x00\x00sNaPpY"
	headerSize = 4
	crcSize    = 4
	blockSize  = 1 << 16

	compressedChunk   = 0x00
	uncompressedChunk = 0x01
	identifierChunk   = 0xff
)

// Match bufio's limit on consecutive reads that return (0, nil).
const maxConsecutiveEmptyReads = 100

var snappyCRCTable = crc32.MakeTable(crc32.Castagnoli)

func maskedCRC(data []byte) uint32 {
	return bits.RotateLeft32(crc32.Checksum(data, snappyCRCTable), -15) + 0xa282ead8
}

func isReadTimeout(err error) bool {
	if err == io.EOF {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}

type readPhase uint8

const (
	readHeader readPhase = iota
	readBody
	skipBody
)

type snappyReader struct {
	src        io.Reader
	err        error
	pendingErr error // Report after processing the bytes that accompanied it.

	phase     readPhase
	kind      byte
	seenID    bool
	remaining int // Body bytes left, including the current scratch buffer.
	offset    int // Bytes already received in the current header, body or skip segment.

	buf     []byte
	decoded []byte
	unread  []byte // Verified data in buf or decoded. Drain before reusing either.
}

// Reset discards all input and output, retaining only scratch storage.
func (r *snappyReader) Reset(src io.Reader) {
	*r = snappyReader{src: src, buf: r.buf, decoded: r.decoded}
}

// Unlike snappy.Reader v0.0.4, a zero-length Read never pulls a frame from
// the transport. It reports any previously observed terminal error.
func (r *snappyReader) Read(p []byte) (int, error) {
	if len(p) == 0 || r.err != nil {
		return 0, r.err
	}
	for len(r.unread) == 0 {
		if err := r.advance(); err != nil {
			if !isReadTimeout(err) {
				r.err = err
			}
			return 0, err
		}
	}
	n := copy(p, r.unread)
	r.unread = r.unread[n:]
	return n, nil
}

func (r *snappyReader) ReadByte() (byte, error) {
	var b [1]byte
	_, err := r.Read(b[:])
	return b[0], err
}

// fill resumes at offset. Even a timeout that completes this phase must
// reach the caller. The retry then completes without another transport read.
func (r *snappyReader) fill(size int) error {
	for emptyReads := 0; r.offset < size; {
		if err := r.pendingErr; err != nil {
			if err == io.ErrUnexpectedEOF || (err == io.EOF && (r.phase != readHeader || r.offset != 0)) {
				return snappy.ErrCorrupt
			}
			return err
		}
		n, err := r.src.Read(r.buf[r.offset:size])
		if n == 0 && err == nil {
			emptyReads++
			if emptyReads == maxConsecutiveEmptyReads {
				return io.ErrNoProgress
			}
			continue
		}
		emptyReads = 0
		r.offset += n
		if err != nil {
			if isReadTimeout(err) {
				return err
			}
			r.pendingErr = err
		}
	}
	r.offset = 0
	return nil
}

func (r *snappyReader) advance() error {
	if r.phase == readHeader {
		if r.buf == nil {
			r.buf = make([]byte, crcSize+snappy.MaxEncodedLen(blockSize))
		}
		if err := r.fill(headerSize); err != nil {
			return err
		}
		if err := r.parseHeader(); err != nil {
			return err
		}
	}

	// v0.0.4 rejects every body over 76,494 bytes before checking its
	// type. Padding and skippable chunks can use all 24 length bits.
	size := min(r.remaining, len(r.buf))
	if err := r.fill(size); err != nil {
		return err
	}
	if r.phase == skipBody {
		r.remaining -= size
		if r.remaining == 0 {
			r.phase = readHeader
		}
		return nil
	}
	r.phase = readHeader
	if r.kind != identifierChunk {
		return r.decode(r.buf[:size])
	}
	if string(r.buf[:size]) != streamID[headerSize:] {
		return snappy.ErrCorrupt
	}
	r.seenID = true
	return nil
}

func (r *snappyReader) parseHeader() error {
	header := binary.LittleEndian.Uint32(r.buf)
	r.kind, r.remaining = byte(header), int(header>>8)
	if !r.seenID && r.kind != identifierChunk {
		return snappy.ErrCorrupt
	}
	if r.kind >= 0x80 && r.kind < identifierChunk {
		r.phase = skipBody
		return nil
	}
	if r.remaining > len(r.buf) {
		return snappy.ErrUnsupported
	}
	switch r.kind {
	case identifierChunk:
		if r.remaining != len(streamID)-headerSize {
			return snappy.ErrCorrupt
		}
	case compressedChunk, uncompressedChunk:
		if r.remaining < crcSize || (r.kind == uncompressedChunk && r.remaining-crcSize > blockSize) {
			return snappy.ErrCorrupt
		}
	default:
		return snappy.ErrUnsupported
	}
	r.phase = readBody
	return nil
}

func (r *snappyReader) decode(body []byte) error {
	data := body[crcSize:]
	if r.kind == compressedChunk {
		// Check before Decode, which can otherwise allocate from an untrusted length.
		n, err := snappy.DecodedLen(data)
		if err != nil || n > blockSize {
			return snappy.ErrCorrupt
		}
		if r.decoded == nil {
			r.decoded = make([]byte, blockSize)
		}
		data, err = snappy.Decode(r.decoded, data)
		if err != nil {
			return snappy.ErrCorrupt
		}
	}
	if maskedCRC(data) != binary.LittleEndian.Uint32(body) {
		return snappy.ErrCorrupt
	}
	r.unread = data
	return nil
}

// Keep small raw chunks in one write. Send larger payloads directly to
// avoid copying them into the framing buffer.
const uncompressedCopyThreshold = 4096

// snappyWriter sends each chunk immediately. A failed write can leave a
// partial frame on the wire, so all errors are terminal until Reset.
type snappyWriter struct {
	dst     io.Writer
	err     error
	buf     []byte
	wroteID bool
}

func (w *snappyWriter) Reset(dst io.Writer) {
	*w = snappyWriter{dst: dst, buf: w.buf}
}

func (w *snappyWriter) Close() error {
	err := w.err
	if err == nil {
		w.err = io.ErrClosedPipe
	}
	return err
}

func (w *snappyWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	written := 0
	for len(p) > 0 {
		size := min(len(p), blockSize)
		complete, err := w.writeChunk(p[:size])
		if complete {
			written += size
		}
		if err != nil {
			w.err = err
			return written, err
		}
		p = p[size:]
	}
	return written, nil
}

func (w *snappyWriter) writePart(p []byte) (complete bool, err error) {
	n, err := w.dst.Write(p)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n == len(p), err
}

// A full payload counts even when its Write also reports an error.
// A header alone never completes a chunk.
func (w *snappyWriter) writeChunk(data []byte) (complete bool, err error) {
	const prefix = len(streamID) + headerSize + crcSize
	if need := prefix + snappy.MaxEncodedLen(len(data)); len(w.buf) < need {
		// Grow on demand for interactive streams, capped at one encoded block.
		size := min(max(need, 2*len(w.buf)), prefix+snappy.MaxEncodedLen(blockSize))
		w.buf = make([]byte, size)
	}
	start := len(streamID)
	if !w.wroteID {
		start = 0
		copy(w.buf, streamID)
		w.wroteID = true
	}

	checksum := maskedCRC(data)
	payload := snappy.Encode(w.buf[prefix:], data)
	kind := byte(compressedChunk)
	// Use the same savings threshold as golang/snappy.
	if len(payload) >= len(data)-len(data)/8 {
		kind = uncompressedChunk
		payload = data
	}
	header := w.buf[len(streamID):prefix]
	binary.LittleEndian.PutUint32(header, uint32(crcSize+len(payload))<<8|uint32(kind))
	binary.LittleEndian.PutUint32(header[headerSize:], checksum)
	if kind == uncompressedChunk {
		if len(data) >= uncompressedCopyThreshold {
			if _, err := w.writePart(w.buf[start:prefix]); err != nil {
				return false, err
			}
			return w.writePart(data)
		}
		copy(w.buf[prefix:], data)
	}
	return w.writePart(w.buf[start : prefix+len(payload)])
}
