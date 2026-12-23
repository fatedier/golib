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
	"encoding/binary"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

var aeadTestAlgorithms = []AEADAlgorithm{
	AEADAlgorithmAES256GCM,
	AEADAlgorithmXChaCha20Poly1305,
}

func TestAEADStreamRoundTrip(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			text := []byte("Go is expressive, concise, clean, and efficient.")
			var buffer bytes.Buffer

			writer, err := NewAEADStreamWriter(&buffer, testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			n, err := writer.Write(text)
			require.NoError(t, err)
			require.Equal(t, len(text), n)

			reader, err := NewAEADStreamReader(&buffer, testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			out, err := io.ReadAll(reader)
			require.NoError(t, err)
			require.Equal(t, text, out)
		})
	}
}

func TestAEADStreamLargeFrames(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		for _, tc := range []struct {
			name    string
			size    int
			maxSize int
		}{
			{"default", DefaultAEADMaxPayloadSize, 0},
			{"oversized", 128 << 10, 128 << 10},
		} {
			t.Run(string(algorithm)+"/"+tc.name, func(t *testing.T) {
				opts := testAEADOptions(algorithm, tc.maxSize)
				payload := bytes.Repeat([]byte("x"), tc.size)
				var wire bytes.Buffer
				w, err := NewAEADStreamWriter(&wire, opts)
				require.NoError(t, err)
				n, err := w.Write(payload)
				require.NoError(t, err)
				require.Equal(t, tc.size, n)

				// Verify one complete frame against the wire format independently of Read.
				nonceSize := w.aead.NonceSize()
				bodyLen := tc.size + w.aead.Overhead()
				prefix := nonceSize + aeadFrameHeaderSize
				data := wire.Bytes()
				require.Len(t, data, prefix+bodyLen)
				require.Equal(t, uint32(bodyLen), binary.BigEndian.Uint32(data[nonceSize:]))
				plain, err := w.aead.Open(nil, data[:nonceSize], data[prefix:], data[:prefix])
				require.NoError(t, err)
				require.Equal(t, payload, plain)

				r, err := NewAEADStreamReader(&wire, opts)
				require.NoError(t, err)
				require.Nil(t, r.scratch)
				out := make([]byte, tc.size)
				n, err = r.Read(out)
				require.NoError(t, err)
				require.Equal(t, tc.size, n)
				require.Equal(t, payload, out)
				require.Nil(t, r.scratch)
				require.Nil(t, r.buf)
			})
		}
	}
}

func TestAEADStreamEmptyWriteWritesNothing(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			var buffer bytes.Buffer

			writer, err := NewAEADStreamWriter(&buffer, testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			n, err := writer.Write(nil)
			require.NoError(t, err)
			require.Zero(t, n)
			require.Empty(t, buffer.Bytes())

			n, err = writer.Write([]byte{})
			require.NoError(t, err)
			require.Zero(t, n)
			require.Empty(t, buffer.Bytes())
		})
	}
}

func TestAEADStreamSplitsLargePayload(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			payload := bytes.Repeat([]byte("abcdefgh"), 20*1024)
			var buffer bytes.Buffer

			opts := testAEADOptions(algorithm, 1024)
			writer, err := NewAEADStreamWriter(&buffer, opts)
			require.NoError(t, err)
			n, err := writer.Write(payload)
			require.NoError(t, err)
			require.Equal(t, len(payload), n)

			reader, err := NewAEADStreamReader(&buffer, opts)
			require.NoError(t, err)
			out, err := io.ReadAll(reader)
			require.NoError(t, err)
			require.Equal(t, payload, out)
		})
	}
}

func TestAEADStreamConsecutiveWritesUseDistinctNonces(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			opts := testAEADOptions(algorithm, 0)
			var buffer bytes.Buffer
			writer, err := NewAEADStreamWriter(&buffer, opts)
			require.NoError(t, err)
			_, err = writer.Write([]byte("a"))
			require.NoError(t, err)
			firstFrameNonce := append([]byte(nil), writer.nonce...)
			_, err = writer.Write([]byte("b"))
			require.NoError(t, err)

			require.NotEqual(t, firstFrameNonce, writer.nonce)
		})
	}
}

func TestAEADStreamSmallReadBuffer(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			payload := bytes.Repeat([]byte("hello world"), 128)
			var buffer bytes.Buffer

			writer, err := NewAEADStreamWriter(&buffer, testAEADOptions(algorithm, 64))
			require.NoError(t, err)
			_, err = writer.Write(payload)
			require.NoError(t, err)

			reader, err := NewAEADStreamReader(&buffer, testAEADOptions(algorithm, 64))
			require.NoError(t, err)
			readBuf := make([]byte, 7)
			var out bytes.Buffer
			for {
				n, err := reader.Read(readBuf)
				if n > 0 {
					out.Write(readBuf[:n])
				}
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
			}
			require.Equal(t, payload, out.Bytes())
		})
	}
}

func TestAEADStreamReaderScratchLifetime(t *testing.T) {
	for _, s := range testAEADStreams(t) {
		t.Run(string(s.algorithm), func(t *testing.T) {
			body := s.prefix + aeadFrameHeaderSize
			src := &splitSource{wire: s.wire, at: body + 3, fault: os.ErrDeadlineExceeded, withData: true}
			r := s.reader(t, src).(*AEADStreamReader)
			require.Nil(t, r.scratch)

			out := make([]byte, len(firstPayload))
			n, err := r.Read(out)
			require.Zero(t, n)
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.Equal(t, readBody, r.phase)
			require.Equal(t, 3, r.offset)
			scratch := r.scratch
			require.Len(t, scratch, s.firstEnd-body)
			require.Equal(t, s.wire[body:body+3], scratch[:3])

			n, err = r.Read(out[:len(out)-1])
			require.NoError(t, err)
			require.Equal(t, len(out)-1, n)
			require.Len(t, r.buf, 1)
			require.Same(t, &scratch[0], &r.scratch[0])
			n, err = r.Read(out[n:])
			require.NoError(t, err)
			require.Equal(t, 1, n)
			require.Equal(t, firstPayload, string(out))
			requireReleasedScratch(t, r, scratch)

			// Inspect the empty frame before Read can advance to the next header.
			require.NoError(t, r.readFrame())
			require.Equal(t, uint64(2), r.frameCount)
			require.Nil(t, r.scratch)
			require.Nil(t, r.buf)
			rest, err := io.ReadAll(r)
			require.NoError(t, err)
			require.Equal(t, lastPayload, string(rest))
			require.ErrorIs(t, r.err, io.EOF)
			require.Nil(t, r.scratch)
			require.Nil(t, r.buf)
		})
	}
}

func TestAEADStreamReaderScratchOnError(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		opts := testAEADOptions(algorithm, 0)
		payload := []byte("secret")
		wire := encryptedAEADPayload(t, algorithm, payload)
		wrongKey := testAEADOptions(algorithm, 0)
		wrongKey.Key[0] ^= 1
		tampered := bytes.Clone(wire)
		tampered[len(tampered)-1] ^= 1

		// The writer refuses to send a frame whose nonce would wrap.
		aead, _, err := newAEAD(opts)
		require.NoError(t, err)
		nonce := bytes.Repeat([]byte{0xff}, aead.NonceSize())
		exhausted := binary.BigEndian.AppendUint32(bytes.Clone(nonce), uint32(len(payload)+aead.Overhead()))
		exhausted = append(exhausted, aead.Seal(nil, nonce, payload, exhausted)...)

		for _, tc := range []struct {
			name  string
			wire  []byte
			opts  AEADStreamOptions
			fault error
			want  string
		}{
			{"truncated", wire, opts, io.EOF, io.ErrUnexpectedEOF.Error()},
			{"read error", wire, opts, io.ErrClosedPipe, io.ErrClosedPipe.Error()},
			{"wrong key", wire, wrongKey, nil, "authentication"},
			{"tampered body", tampered, opts, nil, "authentication"},
			{"nonce exhaustion", exhausted, opts, nil, "frame counter exhausted"},
		} {
			t.Run(string(algorithm)+"/"+tc.name, func(t *testing.T) {
				// Pause before the last byte to capture the in-progress buffer.
				src := &splitSource{wire: tc.wire, at: len(tc.wire) - 1, fault: os.ErrDeadlineExceeded, withData: true}
				r, err := NewAEADStreamReader(src, tc.opts)
				require.NoError(t, err)
				out := make([]byte, len(payload))
				_, err = r.Read(out)
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
				scratch := r.scratch
				require.Len(t, scratch, len(payload)+aead.Overhead())

				src.fault = tc.fault
				n, err := r.Read(out)
				require.Zero(t, n)
				require.ErrorContains(t, err, tc.want)
				requireReleasedScratch(t, r, scratch)
				checkSticky(t, r, err)
			})
		}
	}
}

func requireReleasedScratch(t *testing.T, r *AEADStreamReader, scratch []byte) {
	t.Helper()
	require.Nil(t, r.scratch)
	require.Nil(t, r.buf)
	// Inspect the original bytes before any other operation can borrow the buffer.
	require.Equal(t, make([]byte, len(scratch)), scratch)
}

func TestAEADStreamMidFrameTruncationFails(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			encrypted := encryptedAEADPayload(t, algorithm, []byte("secret"))
			truncated := encrypted[:len(encrypted)-1]

			reader, err := NewAEADStreamReader(bytes.NewReader(truncated), testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			_, err = io.ReadAll(reader)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		})
	}
}

func TestAEADStreamZeroPayloadFrameOnWire(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			opts := testAEADOptions(algorithm, 0)
			var buffer bytes.Buffer
			writer, err := NewAEADStreamWriter(&buffer, opts)
			require.NoError(t, err)
			err = writer.writeFrame(nil)
			require.NoError(t, err)
			_, err = writer.Write([]byte("secret"))
			require.NoError(t, err)

			reader, err := NewAEADStreamReader(bytes.NewReader(buffer.Bytes()), opts)
			require.NoError(t, err)
			out, err := io.ReadAll(reader)
			require.NoError(t, err)
			require.Equal(t, []byte("secret"), out)
		})
	}
}

func TestAEADStreamWrongKeyFails(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			var buffer bytes.Buffer

			writer, err := NewAEADStreamWriter(&buffer, testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			_, err = writer.Write([]byte("secret"))
			require.NoError(t, err)

			opts := testAEADOptions(algorithm, 0)
			opts.Key = []byte("fedcba9876543210fedcba9876543210")
			reader, err := NewAEADStreamReader(&buffer, opts)
			require.NoError(t, err)
			_, err = io.ReadAll(reader)
			require.Error(t, err)
		})
	}
}

func TestAEADStreamTamperedStreamHeaderFails(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			encrypted := encryptedAEADPayload(t, algorithm, []byte("secret"))
			encrypted[0] ^= 0x01

			reader, err := NewAEADStreamReader(bytes.NewReader(encrypted), testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			_, err = io.ReadAll(reader)
			require.Error(t, err)
		})
	}
}

func TestAEADStreamTamperedCiphertextFails(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			encrypted := encryptedAEADPayload(t, algorithm, []byte("secret"))
			encrypted[len(encrypted)-1] ^= 0x01

			reader, err := NewAEADStreamReader(bytes.NewReader(encrypted), testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			_, err = io.ReadAll(reader)
			require.Error(t, err)
		})
	}
}

func TestAEADStreamOutOfOrderFrameFails(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			var buffer bytes.Buffer
			opts := testAEADOptions(algorithm, 0)
			writer, err := NewAEADStreamWriter(&buffer, opts)
			require.NoError(t, err)
			_, err = writer.Write([]byte("a"))
			require.NoError(t, err)
			_, err = writer.Write([]byte("b"))
			require.NoError(t, err)

			nonceSize, overhead := testAEADParams(t, algorithm)
			frameSize := aeadFrameHeaderSize + 1 + overhead
			encrypted := buffer.Bytes()
			streamHeader := append([]byte(nil), encrypted[:nonceSize]...)
			frame1 := encrypted[nonceSize : nonceSize+frameSize]
			frame2 := encrypted[nonceSize+frameSize:]
			swapped := streamHeader
			swapped = append(swapped, frame2...)
			swapped = append(swapped, frame1...)

			reader, err := NewAEADStreamReader(bytes.NewReader(swapped), opts)
			require.NoError(t, err)
			_, err = io.ReadAll(reader)
			require.Error(t, err)
		})
	}
}

func TestAEADStreamPrefixDeletionFails(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			var buffer bytes.Buffer
			opts := testAEADOptions(algorithm, 0)
			writer, err := NewAEADStreamWriter(&buffer, opts)
			require.NoError(t, err)
			_, err = writer.Write([]byte("a"))
			require.NoError(t, err)
			_, err = writer.Write([]byte("b"))
			require.NoError(t, err)

			nonceSize, overhead := testAEADParams(t, algorithm)
			frameSize := aeadFrameHeaderSize + 1 + overhead
			encrypted := buffer.Bytes()
			secondFrame := encrypted[nonceSize+frameSize:]

			forgedStreamHeader := make([]byte, nonceSize)
			copy(forgedStreamHeader, encrypted[:nonceSize])
			require.True(t, incrementNonce(forgedStreamHeader))
			forged := forgedStreamHeader
			forged = append(forged, secondFrame...)

			reader, err := NewAEADStreamReader(bytes.NewReader(forged), opts)
			require.NoError(t, err)
			_, err = io.ReadAll(reader)
			require.Error(t, err)
		})
	}
}

func TestAEADStreamFrameSizeLimit(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			encrypted := encryptedAEADPayload(t, algorithm, bytes.Repeat([]byte("x"), 16))
			opts := testAEADOptions(algorithm, 8)
			reader, err := NewAEADStreamReader(bytes.NewReader(encrypted), opts)
			require.NoError(t, err)
			_, err = io.ReadAll(reader)
			require.ErrorContains(t, err, "exceeds limit")
		})
	}
}

func TestAEADStreamInvalidOptions(t *testing.T) {
	_, err := NewAEADStreamWriter(io.Discard, AEADStreamOptions{
		Algorithm: AEADAlgorithmAES256GCM,
		Key:       []byte("short"),
	})
	require.ErrorContains(t, err, "aead key must be")

	_, err = NewAEADStreamWriter(io.Discard, AEADStreamOptions{
		Algorithm: AEADAlgorithm("unknown"),
		Key:       testAEADKey(),
	})
	require.ErrorContains(t, err, "unsupported aead algorithm")

	_, err = NewAEADStreamWriter(io.Discard, AEADStreamOptions{
		Algorithm:      AEADAlgorithmXChaCha20Poly1305,
		Key:            testAEADKey(),
		MaxPayloadSize: -1,
	})
	require.ErrorContains(t, err, "must not be negative")
}

func TestAEADStreamWriterUsesFullWrites(t *testing.T) {
	for _, algorithm := range aeadTestAlgorithms {
		t.Run(string(algorithm), func(t *testing.T) {
			var writer shortWriter
			streamWriter, err := NewAEADStreamWriter(&writer, testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			_, err = streamWriter.Write([]byte("secret"))
			require.NoError(t, err)

			reader, err := NewAEADStreamReader(bytes.NewReader(writer.Bytes()), testAEADOptions(algorithm, 0))
			require.NoError(t, err)
			out, err := io.ReadAll(reader)
			require.NoError(t, err)
			require.Equal(t, []byte("secret"), out)
		})
	}
}

func TestAEADStreamFrameCountLimits(t *testing.T) {
	var buffer bytes.Buffer
	writer, err := NewAEADStreamWriter(&buffer, testAEADOptions(AEADAlgorithmAES256GCM, 0))
	require.NoError(t, err)
	require.Equal(t, aeadMaxAESGCMFrameCount, writer.maxFrameCount)

	buffer.Reset()
	writer, err = NewAEADStreamWriter(&buffer, testAEADOptions(AEADAlgorithmXChaCha20Poly1305, 0))
	require.NoError(t, err)
	require.Zero(t, writer.maxFrameCount)
}

func TestAEADStreamAESGCMWriterFrameCountLimit(t *testing.T) {
	var buffer bytes.Buffer
	writer, err := NewAEADStreamWriter(&buffer, testAEADOptions(AEADAlgorithmAES256GCM, 0))
	require.NoError(t, err)
	writer.maxFrameCount = 1

	n, err := writer.Write([]byte("a"))
	require.NoError(t, err)
	require.Equal(t, 1, n)

	n, err = writer.Write([]byte("b"))
	require.ErrorContains(t, err, "frame count limit")
	require.Equal(t, 0, n)
}

func TestAEADStreamAESGCMReaderFrameCountLimit(t *testing.T) {
	opts := testAEADOptions(AEADAlgorithmAES256GCM, 1)
	var buffer bytes.Buffer
	writer, err := NewAEADStreamWriter(&buffer, opts)
	require.NoError(t, err)
	_, err = writer.Write([]byte("ab"))
	require.NoError(t, err)

	reader, err := NewAEADStreamReader(bytes.NewReader(buffer.Bytes()), opts)
	require.NoError(t, err)
	reader.maxFrameCount = 1

	out, err := io.ReadAll(reader)
	require.ErrorContains(t, err, "frame count limit")
	require.Equal(t, []byte("a"), out)
}

func TestAEADStreamAESGCMReaderCleanEOFAtFrameCountLimit(t *testing.T) {
	encrypted := encryptedAEADPayload(t, AEADAlgorithmAES256GCM, []byte("a"))

	reader, err := NewAEADStreamReader(bytes.NewReader(encrypted), testAEADOptions(AEADAlgorithmAES256GCM, 0))
	require.NoError(t, err)
	reader.maxFrameCount = 1

	out, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Equal(t, []byte("a"), out)
}

func TestAEADStreamWriteFullPreservesInvalidWriterError(t *testing.T) {
	writerErr := errors.New("writer failed")
	err := writeFull(invalidCountWriter{n: -1, err: writerErr}, []byte("secret"))
	require.ErrorContains(t, err, "invalid write count -1")
	require.ErrorIs(t, err, writerErr)
}

func encryptedAEADPayload(t *testing.T, algorithm AEADAlgorithm, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := NewAEADStreamWriter(&buffer, testAEADOptions(algorithm, 0))
	require.NoError(t, err)
	_, err = writer.Write(payload)
	require.NoError(t, err)
	return buffer.Bytes()
}

func testAEADOptions(algorithm AEADAlgorithm, maxPayloadSize int) AEADStreamOptions {
	return AEADStreamOptions{
		Algorithm:      algorithm,
		Key:            testAEADKey(),
		MaxPayloadSize: maxPayloadSize,
	}
}

func testAEADKey() []byte {
	return []byte("0123456789abcdef0123456789abcdef")
}

func testAEADParams(t *testing.T, algorithm AEADAlgorithm) (nonceSize, overhead int) {
	t.Helper()
	aead, _, err := newAEAD(testAEADOptions(algorithm, 0))
	require.NoError(t, err)
	return aead.NonceSize(), aead.Overhead()
}

type shortWriter struct {
	bytes.Buffer
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:len(p)/2]
	}
	return w.Buffer.Write(p)
}

type invalidCountWriter struct {
	n   int
	err error
}

func (w invalidCountWriter) Write([]byte) (int, error) {
	return w.n, w.err
}
