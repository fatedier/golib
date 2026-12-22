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
	"math/bits"
	"sync"
)

var bufPools = [...]Buffer{
	{size: 1 << 10},
	{size: 2 << 10},
	{size: 4 << 10},
	{size: 8 << 10},
	{size: 16 << 10},
	{size: 32 << 10},
	{size: 64 << 10},
}

func poolForSize(size int) *Buffer {
	if size <= 0 || size > 64<<10 {
		return nil
	}
	// Index 0 covers 1-1024 bytes, index 1 covers 1025-2048, and so on.
	return &bufPools[bits.Len(uint(size-1)>>10)]
}

func GetBuf(size int) []byte {
	if p := poolForSize(size); p != nil {
		return p.Get()[:size]
	}
	return make([]byte, max(size, 0))
}

func PutBuf(buf []byte) {
	if p := poolForSize(cap(buf)); p != nil {
		p.Put(buf)
	}
}

type Buffer struct {
	size int
	pool sync.Pool
}

func NewBuffer(size int) *Buffer {
	return &Buffer{size: size}
}

// Storing an array pointer in sync.Pool avoids boxing a slice on every Put.
func getArray[T any](p *sync.Pool) *T {
	if v := p.Get(); v != nil {
		return v.(*T)
	}
	return new(T)
}

func (p *Buffer) Get() []byte {
	switch p.size {
	case 1 << 10:
		return getArray[[1 << 10]byte](&p.pool)[:]
	case 2 << 10:
		return getArray[[2 << 10]byte](&p.pool)[:]
	case 4 << 10:
		return getArray[[4 << 10]byte](&p.pool)[:]
	case 8 << 10:
		return getArray[[8 << 10]byte](&p.pool)[:]
	case 16 << 10:
		return getArray[[16 << 10]byte](&p.pool)[:]
	case 32 << 10:
		return getArray[[32 << 10]byte](&p.pool)[:]
	case 64 << 10:
		return getArray[[64 << 10]byte](&p.pool)[:]
	default:
		if v := p.pool.Get(); v != nil {
			return v.([]byte)
		}
		return make([]byte, p.size)
	}
}

func (p *Buffer) Put(buf []byte) {
	if cap(buf) != p.size {
		return
	}
	buf = buf[:p.size]
	switch p.size {
	case 1 << 10:
		p.pool.Put((*[1 << 10]byte)(buf))
	case 2 << 10:
		p.pool.Put((*[2 << 10]byte)(buf))
	case 4 << 10:
		p.pool.Put((*[4 << 10]byte)(buf))
	case 8 << 10:
		p.pool.Put((*[8 << 10]byte)(buf))
	case 16 << 10:
		p.pool.Put((*[16 << 10]byte)(buf))
	case 32 << 10:
		p.pool.Put((*[32 << 10]byte)(buf))
	case 64 << 10:
		p.pool.Put((*[64 << 10]byte)(buf))
	default:
		p.pool.Put(buf)
	}
}
