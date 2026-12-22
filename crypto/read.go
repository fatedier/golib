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
	"errors"
	"io"
	"net"
	"os"
)

const maxConsecutiveEmptyReads = 100

type emptyReadCount int

func (c *emptyReadCount) record(n int, err error) error {
	if n > 0 || err != nil {
		*c = 0
		return err
	}
	*c++
	if *c == maxConsecutiveEmptyReads {
		return io.ErrNoProgress
	}
	return nil
}

func isReadTimeout(err error) bool {
	if err == io.EOF {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// readField resumes a fixed-size field at offset. Report a timeout even if
// it completed the field. Defer other errors until all accompanying bytes
// have been processed, which may be at the start of the next field.
func readField(src io.Reader, dst []byte, offset *int, pendingErr *error) error {
	var emptyReads emptyReadCount
	for *offset < len(dst) {
		if err := *pendingErr; err != nil {
			if err == io.EOF && *offset != 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}

		n, err := src.Read(dst[*offset:])
		*offset += n
		if err = emptyReads.record(n, err); err != nil {
			if isReadTimeout(err) {
				return err
			}
			*pendingErr = err
		}
	}
	return nil
}
