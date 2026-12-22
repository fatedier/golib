// Copyright 2018 fatedier, fatedier@gmail.com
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

package pool

import (
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetBuf(t *testing.T) {
	for _, size := range []int{-1, 0} {
		buf := GetBuf(size)
		require.NotNil(t, buf)
		require.Empty(t, buf)
		require.Zero(t, cap(buf))
		PutBuf(buf)
	}

	lower := 1
	for tier := 1 << 10; tier <= 64<<10; tier *= 2 {
		for _, size := range []int{lower, tier - 1, tier} {
			buf := GetBuf(size)
			require.Len(t, buf, size)
			require.Equal(t, tier, cap(buf))
			PutBuf(buf[:1])
		}
		checkShortenedReuse(t, tier, func() []byte { return GetBuf(tier) }, PutBuf)
		lower = tier + 1
	}
}

func TestPutBuf(t *testing.T) {
	PutBuf(nil)
	for _, size := range []int{64<<10 + 1, 128 << 10} {
		buf := GetBuf(size)
		require.Len(t, buf, size)
		require.Equal(t, size, cap(buf))
		first := &buf[0]
		PutBuf(buf)
		require.NotSame(t, first, &GetBuf(size)[0])
	}
	for tier := 1 << 10; tier <= 64<<10; tier *= 2 {
		PutBuf(make([]byte, 0, tier-1))
		PutBuf(make([]byte, 1, tier+1))
		buf := GetBuf(tier)
		require.Len(t, buf, tier)
		require.Equal(t, tier, cap(buf))
		PutBuf(buf)
	}
}

func checkShortenedReuse(t *testing.T, size int, get func() []byte, put func([]byte)) {
	t.Helper()
	buf := get()
	// sync.Pool may drop individual entries, especially under the race detector.
	for range 64 {
		first := &buf[0]
		put(buf[:0])
		buf = get()
		require.Len(t, buf, size)
		require.Equal(t, size, cap(buf))
		if &buf[0] == first {
			put(buf)
			return
		}
	}
	t.Fatalf("no reuse of shortened %d-byte buffers", size)
}

func TestConcurrentGetPutBuf(t *testing.T) {
	var wg sync.WaitGroup
	for worker := range 16 {
		wg.Go(func() {
			for i := range 256 {
				tier := 1024 << ((worker + i) % 7)
				size := tier - i
				buf := GetBuf(size)
				if len(buf) != size || cap(buf) != tier {
					t.Errorf("GetBuf(%d): len=%d cap=%d, want cap=%d", size, len(buf), cap(buf), tier)
					return
				}
				buf[0] = byte(worker)
				PutBuf(buf[:i])
				PutBuf(make([]byte, 1025+i))
			}
		})
	}
	wg.Wait()
}

func TestBuffer(t *testing.T) {
	for _, size := range []int{100, 1 << 10, 2 << 10, 4 << 10, 8 << 10, 16 << 10, 32 << 10, 64 << 10} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			p := NewBuffer(size)
			p.Put(nil)
			p.Put(make([]byte, size-1))
			p.Put(make([]byte, 1, size+1))
			buf := p.Get()
			require.Len(t, buf, size)
			require.Equal(t, size, cap(buf))
			p.Put(buf)
			checkShortenedReuse(t, size, p.Get, p.Put)
		})
	}
}

func BenchmarkGetPutBuf(b *testing.B) {
	for size := 1 << 10; size <= 64<<10; size *= 2 {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				PutBuf(GetBuf(size))
			}
		})
	}
}

func BenchmarkBuffer32K(b *testing.B) {
	p := NewBuffer(32 << 10)
	b.ReportAllocs()
	for b.Loop() {
		p.Put(p.Get())
	}
}
