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

package net

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

func Dial(addr string, opts ...DialOption) (c net.Conn, err error) {
	return DialContext(context.Background(), addr, opts...)
}

func DialContext(ctx context.Context, addr string, opts ...DialOption) (c net.Conn, err error) {
	op := defaultDialOptions()

	for _, opt := range opts {
		opt.apply(&op)
	}

	if op.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, op.timeout)
		defer cancel()
	}

	// call before dial hooks
	dialMetas := make(DialMetas)
	ctx = context.WithValue(ctx, dialCtxKey, dialMetas)

	for _, v := range op.beforeHooks {
		ctx = v.Hook(ctx, addr)
	}

	if op.proxyAddr != "" {
		support := slices.Contains(supportedDialProxyTypes, op.proxyType)
		if !support {
			return nil, fmt.Errorf("ProxyType must be http, https, socks5 or ntlm, not [%s]", op.proxyType)
		}
	}

	// dial a new connection
	dstAddr := addr
	if op.proxyAddr != "" {
		dstAddr = op.proxyAddr
	}

	if op.dialer != nil {
		c, err = op.dialer(ctx, dstAddr)
	} else {
		c, err = dial(ctx, dstAddr, op)
	}
	if err != nil {
		return nil, err
	}

	if len(op.afterHooks) == 0 {
		return c, nil
	}

	// call after dial hooks
	sort.SliceStable(op.afterHooks, func(i, j int) bool {
		return op.afterHooks[i].Priority < op.afterHooks[j].Priority
	})

	deadline, hasDeadline := ctx.Deadline()

	var (
		mu       sync.Mutex
		conns    = []net.Conn{c}
		canceled bool
	)
	abortAll := func() {
		mu.Lock()
		toClose := slices.Clone(conns)
		mu.Unlock()
		abortConns(toClose...)
	}

	stopCancel := func() bool { return true }
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			mu.Lock()
			canceled = true
			mu.Unlock()
			abortAll()
		})
	}

	for _, v := range op.afterHooks {
		if hasDeadline {
			if err = c.SetDeadline(deadline); err != nil {
				ctxErr := ctx.Err()
				abortAll()
				stopCancel()
				if ctxErr != nil {
					return nil, ctxErr
				}
				return nil, err
			}
		}

		nextCtx, nextConn, err := v.Hook(ctx, c, addr)
		if err != nil {
			ctxErr := ctx.Err()
			// Abort underlying transport first while cancellation remains active,
			// so closing wrappers like *tls.Conn cannot stall on close_notify.
			abortAll()
			stopCancel()
			if ctxErr != nil {
				return nil, ctxErr
			}
			return nil, err
		}
		if nextCtx != nil {
			ctx = nextCtx
		}
		c = nextConn

		mu.Lock()
		if c != nil {
			conns = append(conns, c)
		}
		wasCanceled := canceled
		mu.Unlock()
		if wasCanceled {
			abortAll()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, context.Canceled
		}
	}

	if !stopCancel() {
		abortAll()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, context.Canceled
	}

	if hasDeadline {
		if err = c.SetDeadline(time.Time{}); err != nil {
			abortAll()
			return nil, err
		}
	}
	return c, nil
}

func abortConns(conns ...net.Conn) {
	type netConnUnwrapper interface {
		NetConn() net.Conn
	}
	for _, conn := range conns {
		if conn == nil {
			continue
		}
		var chain [16]net.Conn
		n := 0
		for cur := conn; cur != nil && n < len(chain); {
			chain[n] = cur
			n++
			unwrapper, ok := cur.(netConnUnwrapper)
			if !ok {
				break
			}
			cur = unwrapper.NetConn()
		}
		for i := n - 1; i >= 0; i-- {
			_ = chain[i].SetDeadline(time.Now())
			_ = chain[i].Close()
		}
	}
}

func dial(ctx context.Context, addr string, op dialOptions) (c net.Conn, err error) {
	switch op.protocol {
	case "tcp":
		dialer := newTCPDialer(op)
		return dialer.DialContext(ctx, "tcp", addr)
	case "kcp":
		return dialKCPServer(ctx, addr)
	default:
		return nil, fmt.Errorf("unsupport protocol: %s", op.protocol)
	}
}

func newTCPDialer(op dialOptions) *net.Dialer {
	dialer := &net.Dialer{
		Timeout:   op.timeout,
		KeepAlive: op.keepAlive,
	}
	if op.laddr != "" {
		if tcpAddr, err := net.ResolveTCPAddr("tcp", fmt.Sprintf("%s:", op.laddr)); err == nil {
			dialer.LocalAddr = tcpAddr
		}
	}
	return dialer
}

func dialKCPServer(ctx context.Context, addr string) (c net.Conn, err error) {
	if err = ctx.Err(); err != nil {
		return nil, err
	}

	resolvedAddr, err := resolveKCPAddr(ctx, addr)
	if err != nil {
		return nil, err
	}

	if err = ctx.Err(); err != nil {
		return nil, err
	}

	kcpConn, errRet := kcp.DialWithOptions(resolvedAddr, nil, 10, 3)
	if errRet != nil {
		err = errRet
		return
	}
	kcpConn.SetStreamMode(true)
	kcpConn.SetWriteDelay(true)
	kcpConn.SetNoDelay(1, 20, 2, 1)
	kcpConn.SetWindowSize(128, 512)
	kcpConn.SetMtu(1350)
	kcpConn.SetACKNoDelay(false)
	_ = kcpConn.SetReadBuffer(4194304)
	_ = kcpConn.SetWriteBuffer(4194304)
	c = kcpConn
	return
}

func resolveKCPAddr(ctx context.Context, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	portNum, err := net.DefaultResolver.LookupPort(ctx, "udp", port)
	if err != nil {
		return "", err
	}
	if host == "" {
		return net.JoinHostPort("", strconv.Itoa(portNum)), nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	selected := ips[0]
	if !strings.Contains(addr, "[") {
		for _, ip := range ips {
			if ip.IP.To4() != nil {
				selected = ip
				break
			}
		}
	}
	return net.JoinHostPort(selected.String(), strconv.Itoa(portNum)), nil
}
