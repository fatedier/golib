package net

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDial(t *testing.T) {
	require := require.New(t)

	l, err := net.Listen("tcp", "127.0.0.1:")
	require.NoError(err)

	c, err := Dial(l.Addr().String())
	require.NoError(err)
	require.NotNil(c)
	c.Close()
}

func TestDialTimeout(t *testing.T) {
	require := require.New(t)

	timeout := 200 * time.Millisecond
	op := defaultDialOptions()
	WithTimeout(timeout).apply(&op)

	require.Equal(timeout, newTCPDialer(op).Timeout)
}

func TestHTTPSProxyAutoServerName(t *testing.T) {
	require := require.New(t)

	// Start a TLS server to verify the auto-derived ServerName works
	cert, certPool := newLocalhostTestCertificate(t)

	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	l, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(err)
	defer l.Close()

	// Accept one TLS connection and respond with HTTP 200 to CONNECT
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, _ := http.ReadRequest(bufio.NewReader(conn))
		if req != nil && req.Method == "CONNECT" {
			fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		}
	}()

	// Build TLS config with NO ServerName -- it should be auto-derived from proxyAddr
	proxyTLSCfg := &tls.Config{
		RootCAs: certPool,
		// ServerName intentionally left empty
	}

	ctx := context.Background()
	dialMetas := make(DialMetas)
	ctx = context.WithValue(ctx, dialCtxKey, dialMetas)
	dialMetas[proxyTLSConfigKey] = proxyTLSCfg

	rawConn, err := net.Dial("tcp", l.Addr().String())
	require.NoError(err)
	defer rawConn.Close()

	// proxyAddr is "127.0.0.1:<port>" -- but cert has SAN for 127.0.0.1, so this should work
	conn, err := httpsProxyAfterHook(ctx, rawConn, "10.0.0.1:7000", l.Addr().String())
	require.NoError(err)
	require.NotNil(conn)
}

func TestHTTPSProxyAutoServerNameWithInsecureSkipVerify(t *testing.T) {
	require := require.New(t)

	cert, _ := newLocalhostTestCertificate(t)

	tlsConfig := &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "localhost" {
				return nil, fmt.Errorf("unexpected SNI %q", hello.ServerName)
			}
			return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
		},
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(err)
	defer l.Close()

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, _ := http.ReadRequest(bufio.NewReader(conn))
		if req != nil && req.Method == "CONNECT" {
			fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		}
	}()

	proxyTLSCfg := &tls.Config{
		InsecureSkipVerify: true,
	}

	ctx := context.Background()
	dialMetas := make(DialMetas)
	ctx = context.WithValue(ctx, dialCtxKey, dialMetas)
	dialMetas[proxyTLSConfigKey] = proxyTLSCfg

	rawConn, err := net.Dial("tcp", l.Addr().String())
	require.NoError(err)
	defer rawConn.Close()

	conn, err := httpsProxyAfterHook(ctx, rawConn, "10.0.0.1:7000", "localhost:"+fmt.Sprint(l.Addr().(*net.TCPAddr).Port))
	require.NoError(err)
	require.NotNil(conn)
}

func TestHTTPSProxyTLSHandshakeFailure(t *testing.T) {
	require := require.New(t)

	cert, _ := newLocalhostTestCertificate(t)

	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	l, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(err)
	defer l.Close()

	go func() {
		conn, _ := l.Accept()
		if conn != nil {
			conn.Close()
		}
	}()

	// Use an empty RootCAs pool so the self-signed cert is not trusted
	ctx := context.Background()
	dialMetas := make(DialMetas)
	ctx = context.WithValue(ctx, dialCtxKey, dialMetas)

	rawConn, err := net.Dial("tcp", l.Addr().String())
	require.NoError(err)
	defer rawConn.Close()

	_, err = httpsProxyAfterHook(ctx, rawConn, "10.0.0.1:7000", l.Addr().String())
	require.Error(err)
	require.Contains(err.Error(), "TLS handshake with HTTPS proxy")
}

func TestHTTPSProxyAfterHook(t *testing.T) {
	require := require.New(t)
	const timeout = 5 * time.Second
	payload := []byte("hello")
	errCh := make(chan error, 2)

	// Start a TLS server that speaks HTTP CONNECT (simulates an HTTPS proxy)
	cert, certPool := newLocalhostTestCertificate(t)

	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	l, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(err)
	defer l.Close()

	// backend target server
	backendL, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(err)
	defer backendL.Close()

	go func() {
		conn, err := backendL.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, buf); err != nil {
			errCh <- err
			return
		}
		_, err = conn.Write(buf)
		errCh <- err
	}()

	// proxy handler: accept CONNECT, then pipe to backend
	go func() {
		conn, err := l.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			errCh <- err
			return
		}

		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			errCh <- err
			return
		}
		if req.Method != "CONNECT" {
			errCh <- fmt.Errorf("unexpected method %q", req.Method)
			return
		}

		// connect to backend
		backend, err := net.Dial("tcp", backendL.Addr().String())
		if err != nil {
			errCh <- err
			return
		}
		defer backend.Close()
		if err := backend.SetDeadline(time.Now().Add(timeout)); err != nil {
			errCh <- err
			return
		}

		if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			errCh <- err
			return
		}

		if _, err := io.CopyN(backend, conn, int64(len(payload))); err != nil {
			errCh <- err
			return
		}
		_, err = io.CopyN(conn, backend, int64(len(payload)))
		errCh <- err
	}()

	// Build a TLS config that trusts our test cert
	proxyTLSCfg := &tls.Config{
		RootCAs:    certPool,
		ServerName: "localhost",
	}

	// Dial through the HTTPS proxy
	ctx := context.Background()
	dialMetas := make(DialMetas)
	ctx = context.WithValue(ctx, dialCtxKey, dialMetas)
	dialMetas[proxyTLSConfigKey] = proxyTLSCfg

	// TCP connect to the TLS proxy
	rawConn, err := net.Dial("tcp", l.Addr().String())
	require.NoError(err)
	defer rawConn.Close()
	require.NoError(rawConn.SetDeadline(time.Now().Add(timeout)))

	// Run the https proxy hook which does TLS + CONNECT
	conn, err := httpsProxyAfterHook(ctx, rawConn, backendL.Addr().String(), l.Addr().String())
	require.NoError(err)
	require.NotNil(conn)
	defer conn.Close()
	require.NoError(conn.SetDeadline(time.Now().Add(timeout)))

	// Verify data flows through the tunnel
	_, err = conn.Write(payload)
	require.NoError(err)

	buf := make([]byte, len(payload))
	n, err := io.ReadFull(conn, buf)
	require.NoError(err)
	require.Equal(payload, buf[:n])

	waitErr := func() error {
		select {
		case err := <-errCh:
			return err
		case <-time.After(timeout):
			return fmt.Errorf("timeout waiting for proxy test goroutine")
		}
	}
	require.NoError(waitErr())
	require.NoError(waitErr())
}

func TestNTLMHTTPProxyAfterHookUsesUsernameDirectly(t *testing.T) {
	require := require.New(t)
	const timeout = 5 * time.Second

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	require.NoError(clientConn.SetDeadline(time.Now().Add(timeout)))
	require.NoError(serverConn.SetDeadline(time.Now().Add(timeout)))

	errCh := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(serverConn)

		req, err := http.ReadRequest(reader)
		if err != nil {
			errCh <- err
			return
		}
		if req.Method != "CONNECT" {
			errCh <- fmt.Errorf("unexpected method %q", req.Method)
			return
		}

		negotiateHeader := req.Header.Get("Proxy-Authorization")
		if negotiateHeader == "" {
			errCh <- fmt.Errorf("missing Proxy-Authorization on negotiate request")
			return
		}
		negotiateMessage, err := decodeNTLMNegotiateHeader(negotiateHeader)
		if err != nil {
			errCh <- err
			return
		}
		if len(negotiateMessage) < 40 {
			errCh <- fmt.Errorf("negotiate message too short: %d", len(negotiateMessage))
			return
		}
		flags := binary.LittleEndian.Uint32(negotiateMessage[12:16])
		if flags&ntlmNegotiateOEMDomainSupplied != 0 {
			errCh <- fmt.Errorf("unexpected OEM domain supplied flag in negotiate message")
			return
		}
		if bytes.Contains(negotiateMessage[40:], []byte("DOMAIN")) {
			errCh <- fmt.Errorf("unexpected user domain in negotiate payload")
			return
		}

		challenge, err := createNTLMTestChallenge()
		if err != nil {
			errCh <- err
			return
		}
		challengeResp := "HTTP/1.1 407 Proxy Authentication Required\r\n" +
			"Proxy-Authenticate: Negotiate " + challenge + "\r\n" +
			"Content-Length: 0\r\n\r\n"
		if _, err := fmt.Fprint(serverConn, challengeResp); err != nil {
			errCh <- err
			return
		}

		req, err = http.ReadRequest(reader)
		if err != nil {
			errCh <- err
			return
		}
		authenticateHeader := req.Header.Get("Proxy-Authorization")
		if authenticateHeader == "" {
			errCh <- fmt.Errorf("missing Proxy-Authorization on authenticate request")
			return
		}
		authenticateMessage, err := decodeNTLMNegotiateHeader(authenticateHeader)
		if err != nil {
			errCh <- err
			return
		}
		if len(authenticateMessage) < 8 || !bytes.Equal(authenticateMessage[:8], []byte{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0}) {
			errCh <- fmt.Errorf("unexpected NTLM authenticate message signature")
			return
		}

		_, err = fmt.Fprintf(serverConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		errCh <- err
	}()

	ctx := context.Background()
	dialMetas := make(DialMetas)
	ctx = context.WithValue(ctx, dialCtxKey, dialMetas)
	dialMetas[proxyAuthKey] = &ProxyAuth{
		Username: `DOMAIN\alice`,
		Passwd:   "password",
	}

	conn, err := ntlmHTTPProxyAfterHook(ctx, clientConn, "10.0.0.1:7000")
	require.NoError(err)
	require.NotNil(conn)

	select {
	case err := <-errCh:
		require.NoError(err)
	case <-time.After(timeout):
		t.Fatal("timeout waiting for NTLM proxy test goroutine")
	}
}

const ntlmNegotiateOEMDomainSupplied uint32 = 1 << 12

func decodeNTLMNegotiateHeader(header string) ([]byte, error) {
	const prefix = "Negotiate "
	if !strings.HasPrefix(header, prefix) {
		return nil, fmt.Errorf("unexpected negotiate header %q", header)
	}
	return base64.StdEncoding.DecodeString(header[len(prefix):])
}

type ntlmTestMessageHeader struct {
	Signature   [8]byte
	MessageType uint32
}

type ntlmTestVarField struct {
	Len          uint16
	MaxLen       uint16
	BufferOffset uint32
}

type ntlmTestChallengeMessageFields struct {
	MessageHeader   ntlmTestMessageHeader
	TargetName      ntlmTestVarField
	NegotiateFlags  uint32
	ServerChallenge [8]byte
	Reserved        [8]byte
	TargetInfo      ntlmTestVarField
}

func createNTLMTestChallenge() (string, error) {
	msg := ntlmTestChallengeMessageFields{
		MessageHeader: ntlmTestMessageHeader{
			Signature:   [8]byte{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0},
			MessageType: 2,
		},
		NegotiateFlags:  0xa0888201,
		ServerChallenge: [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
	}

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &msg); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

func newLocalhostTestCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	certPool := x509.NewCertPool()
	require.True(t, certPool.AppendCertsFromPEM(certPEM))

	return cert, certPool
}

func startSilentTCPListener(t *testing.T) (string, func()) {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		mu    sync.Mutex
		conns []net.Conn
		wg    sync.WaitGroup
	)
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	})

	cleanup := func() {
		_ = l.Close()
		wg.Wait()
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
	}
	return l.Addr().String(), cleanup
}

func TestDialContextTimeoutCoversAfterHook(t *testing.T) {
	require := require.New(t)
	addr, cleanup := startSilentTCPListener(t)
	defer cleanup()

	start := time.Now()
	_, err := DialContext(
		context.Background(),
		addr,
		WithTimeout(120*time.Millisecond),
		WithAfterHook(AfterHook{
			Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
				buf := make([]byte, 1)
				_, err := c.Read(buf)
				return ctx, c, err
			},
		}),
	)
	elapsed := time.Since(start)
	require.Error(err)
	require.True(errors.Is(err, context.DeadlineExceeded) || isTimeoutError(err), "unexpected error: %v", err)
	require.Less(elapsed, 2*time.Second)
}

func TestDialContextTimeoutCoversProxyHooks(t *testing.T) {
	proxyTypes := []string{"http", "https", "socks5", "ntlm"}
	for _, proxyType := range proxyTypes {
		t.Run(proxyType, func(t *testing.T) {
			require := require.New(t)
			proxyAddr, cleanup := startSilentTCPListener(t)
			defer cleanup()

			opts := []DialOption{
				WithTimeout(120 * time.Millisecond),
				WithProxy(proxyType, proxyAddr),
			}
			if proxyType == "https" {
				opts = append(opts, WithProxyTLSConfig(&tls.Config{InsecureSkipVerify: true}))
			}

			start := time.Now()
			_, err := DialContext(context.Background(), "10.0.0.1:7000", opts...)
			elapsed := time.Since(start)
			require.Error(err)
			require.True(errors.Is(err, context.DeadlineExceeded) || isTimeoutError(err), "unexpected error for %s: %v", proxyType, err)
			require.Less(elapsed, 2*time.Second)
		})
	}
}

func TestDialContextTimeoutCoversTLSHandshake(t *testing.T) {
	require := require.New(t)
	addr, cleanup := startSilentTCPListener(t)
	defer cleanup()

	start := time.Now()
	_, err := DialContext(
		context.Background(),
		addr,
		WithTimeout(120*time.Millisecond),
		WithTLSConfig(&tls.Config{InsecureSkipVerify: true}),
	)
	elapsed := time.Since(start)
	require.Error(err)
	require.True(errors.Is(err, context.DeadlineExceeded) || isTimeoutError(err), "unexpected error: %v", err)
	require.Less(elapsed, 2*time.Second)
}

func TestDialContextTLSHandshakeCompletedAndHookOrder(t *testing.T) {
	t.Run("custom head byte before TLS", func(t *testing.T) {
		require := require.New(t)
		cert, certPool := newLocalhostTestCertificate(t)

		rawListener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(err)
		defer rawListener.Close()

		const headByte byte = 0x17
		errCh := make(chan error, 1)
		go func() {
			rawConn, err := rawListener.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer rawConn.Close()
			_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))

			buf := make([]byte, 1)
			if _, err := io.ReadFull(rawConn, buf); err != nil {
				errCh <- err
				return
			}
			if buf[0] != headByte {
				errCh <- fmt.Errorf("unexpected head byte: 0x%x", buf[0])
				return
			}

			tlsServer := tls.Server(rawConn, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tlsServer.Handshake(); err != nil {
				errCh <- err
				return
			}
			msg := make([]byte, 4)
			if _, err := io.ReadFull(tlsServer, msg); err != nil {
				errCh <- err
				return
			}
			_, err = tlsServer.Write(msg)
			errCh <- err
		}()

		conn, err := DialContext(
			context.Background(),
			rawListener.Addr().String(),
			WithTimeout(5*time.Second),
			WithAfterHook(AfterHook{
				Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
					_, err := c.Write([]byte{headByte})
					return ctx, c, err
				},
			}),
			WithTLSConfig(&tls.Config{RootCAs: certPool, ServerName: "localhost"}),
		)
		require.NoError(err)
		defer conn.Close()

		tlsConn, ok := conn.(*tls.Conn)
		require.True(ok)
		require.True(tlsConn.ConnectionState().HandshakeComplete)

		_, err = conn.Write([]byte("ping"))
		require.NoError(err)
		reply := make([]byte, 4)
		_, err = io.ReadFull(conn, reply)
		require.NoError(err)
		require.Equal([]byte("ping"), reply)
		require.NoError(<-errCh)
	})

	t.Run("TLS before higher-priority hook", func(t *testing.T) {
		require := require.New(t)
		cert, certPool := newLocalhostTestCertificate(t)

		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		require.NoError(err)
		defer l.Close()

		errCh := make(chan error, 1)
		go func() {
			conn, err := l.Accept()
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			buf := make([]byte, 2)
			if _, err := io.ReadFull(conn, buf); err != nil {
				errCh <- err
				return
			}
			_, err = conn.Write(buf)
			errCh <- err
		}()

		var handshakeCompleteInNextHook bool
		conn, err := DialContext(
			context.Background(),
			l.Addr().String(),
			WithTimeout(5*time.Second),
			WithTLSConfigAndPriority(100, &tls.Config{RootCAs: certPool, ServerName: "localhost"}),
			WithAfterHook(AfterHook{
				Priority: 110,
				Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
					tlsConn, ok := c.(*tls.Conn)
					if !ok {
						return ctx, c, fmt.Errorf("expected *tls.Conn")
					}
					handshakeCompleteInNextHook = tlsConn.ConnectionState().HandshakeComplete
					if _, err := c.Write([]byte("ok")); err != nil {
						return ctx, c, err
					}
					buf := make([]byte, 2)
					if _, err := io.ReadFull(c, buf); err != nil {
						return ctx, c, err
					}
					return ctx, c, nil
				},
			}),
		)
		require.NoError(err)
		defer conn.Close()
		require.True(handshakeCompleteInNextHook)
		require.NoError(<-errCh)
	})
}

func TestDialContextCancelAbortsBlockedAfterHook(t *testing.T) {
	require := require.New(t)
	addr, cleanup := startSilentTCPListener(t)
	defer cleanup()

	ctx, cancel := context.WithCancel(context.Background())
	hookStarted := make(chan struct{})

	go func() {
		<-hookStarted
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, err := DialContext(
		ctx,
		addr,
		WithTimeout(0),
		WithAfterHook(AfterHook{
			Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
				close(hookStarted)
				buf := make([]byte, 1)
				_, err := c.Read(buf)
				return ctx, c, err
			},
		}),
	)
	elapsed := time.Since(start)
	require.ErrorIs(err, context.Canceled)
	require.Less(elapsed, 2*time.Second)
}

func TestDialContextClearsDeadlineAfterSuccess(t *testing.T) {
	require := require.New(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(err)
	defer l.Close()

	errCh := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		// Hook exchange
		buf := make([]byte, 2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			errCh <- err
			return
		}
		if _, err := conn.Write([]byte("hi")); err != nil {
			errCh <- err
			return
		}
		// Post-dial exchange after dial timeout has elapsed
		if _, err := io.ReadFull(conn, buf); err != nil {
			errCh <- err
			return
		}
		_, err = conn.Write(buf)
		errCh <- err
	}()

	const dialTimeout = 100 * time.Millisecond
	conn, err := DialContext(
		context.Background(),
		l.Addr().String(),
		WithTimeout(dialTimeout),
		WithAfterHook(AfterHook{
			Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
				if _, err := c.Write([]byte("go")); err != nil {
					return ctx, c, err
				}
				buf := make([]byte, 2)
				if _, err := io.ReadFull(c, buf); err != nil {
					return ctx, c, err
				}
				return ctx, c, nil
			},
		}),
	)
	require.NoError(err)
	defer conn.Close()

	// Wait past the dial timeout to verify deadline was cleared and conn was not closed.
	time.Sleep(dialTimeout + 60*time.Millisecond)

	_, err = conn.Write([]byte("ok"))
	require.NoError(err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(conn, reply)
	require.NoError(err)
	require.Equal([]byte("ok"), reply)
	require.NoError(<-errCh)
}

func TestDialContextNonPositiveTimeoutRespectsCallerContext(t *testing.T) {
	require := require.New(t)
	addr, cleanup := startSilentTCPListener(t)
	defer cleanup()

	// WithTimeout(0) with a caller deadline still enforces the caller's deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, err := DialContext(
		ctx,
		addr,
		WithTimeout(0),
		WithAfterHook(AfterHook{
			Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
				buf := make([]byte, 1)
				_, err := c.Read(buf)
				return ctx, c, err
			},
		}),
	)
	require.Error(err)
	require.True(errors.Is(err, context.DeadlineExceeded) || isTimeoutError(err), "unexpected error: %v", err)

	// WithTimeout(0) with context.Background() succeeds without adding a deadline.
	conn, err := DialContext(
		context.Background(),
		addr,
		WithTimeout(0),
		WithAfterHook(AfterHook{
			Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
				_, hasDeadline := ctx.Deadline()
				require.False(hasDeadline)
				return ctx, c, nil
			},
		}),
	)
	require.NoError(err)
	conn.Close()
}

func TestDialContextKCPContextCancelAndDial(t *testing.T) {
	require := require.New(t)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := DialContext(canceledCtx, "127.0.0.1:1", WithProtocol("kcp"))
	require.ErrorIs(err, context.Canceled)

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(err)
	defer udpConn.Close()

	conn, err := DialContext(context.Background(), udpConn.LocalAddr().String(), WithProtocol("kcp"), WithTimeout(2*time.Second))
	require.NoError(err)
	require.NotNil(conn)
	require.NoError(conn.Close())

	// Dual-stack hostname (localhost) preserves net.ResolveUDPAddr IPv4 preference.
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	resolved, err := resolveKCPAddr(context.Background(), fmt.Sprintf("localhost:%d", port))
	require.NoError(err)
	resolvedHost, _, err := net.SplitHostPort(resolved)
	require.NoError(err)
	require.NotNil(net.ParseIP(resolvedHost).To4(), "expected IPv4 address for localhost, got %q", resolved)

	// Explicit IPv6 literal preserves IPv6.
	resolvedV6, err := resolveKCPAddr(context.Background(), fmt.Sprintf("[::1]:%d", port))
	require.NoError(err)
	require.Equal(fmt.Sprintf("[::1]:%d", port), resolvedV6)
}

func TestProxyAfterHookWriteErrors(t *testing.T) {
	require := require.New(t)

	clientConn, serverConn := net.Pipe()
	require.NoError(clientConn.Close())
	require.NoError(serverConn.Close())

	ctx := context.WithValue(context.Background(), dialCtxKey, make(DialMetas))

	_, err := httpProxyAfterHook(ctx, clientConn, "10.0.0.1:7000")
	require.Error(err)

	_, err = ntlmHTTPProxyAfterHook(ctx, clientConn, "10.0.0.1:7000")
	require.Error(err)
}

func TestDialContextAfterHookNilCtxOnError(t *testing.T) {
	require := require.New(t)
	addr, cleanup := startSilentTCPListener(t)
	defer cleanup()

	hookErr := errors.New("hook failed")
	_, err := DialContext(
		context.Background(),
		addr,
		WithTimeout(time.Second),
		WithAfterHook(AfterHook{
			Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
				return nil, nil, hookErr
			},
		}),
	)
	require.ErrorIs(err, hookErr)
}

func TestDialContextTLSCleanupDoesNotStallOnBackpressure(t *testing.T) {
	t.Run("later hook error returns promptly and preserves error", func(t *testing.T) {
		require := require.New(t)
		cert, certPool := newLocalhostTestCertificate(t)

		clientPipe, serverPipe := net.Pipe()
		defer serverPipe.Close()

		handshakeDone := make(chan error, 1)
		go func() {
			tlsServer := tls.Server(serverPipe, &tls.Config{Certificates: []tls.Certificate{cert}})
			// Complete TLS handshake then stop reading so any close_notify write would backpressure.
			handshakeDone <- tlsServer.Handshake()
		}()

		laterErr := errors.New("later hook failed")
		start := time.Now()
		_, err := DialContext(
			context.Background(),
			"localhost:443",
			newFuncDialOption(func(do *dialOptions) {
				do.dialer = func(context.Context, string) (net.Conn, error) {
					return clientPipe, nil
				}
			}),
			WithTimeout(120*time.Millisecond),
			WithTLSConfigAndPriority(100, &tls.Config{RootCAs: certPool, ServerName: "localhost"}),
			WithAfterHook(AfterHook{
				Priority: 110,
				Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
					return ctx, c, laterErr
				},
			}),
		)
		elapsed := time.Since(start)
		require.NoError(<-handshakeDone)
		require.ErrorIs(err, laterErr)
		require.Less(elapsed, time.Second)
	})

	t.Run("later hook timeout returns within dial budget", func(t *testing.T) {
		require := require.New(t)
		cert, certPool := newLocalhostTestCertificate(t)

		clientPipe, serverPipe := net.Pipe()
		defer serverPipe.Close()

		handshakeDone := make(chan error, 1)
		go func() {
			tlsServer := tls.Server(serverPipe, &tls.Config{Certificates: []tls.Certificate{cert}})
			handshakeDone <- tlsServer.Handshake()
		}()

		start := time.Now()
		_, err := DialContext(
			context.Background(),
			"localhost:443",
			newFuncDialOption(func(do *dialOptions) {
				do.dialer = func(context.Context, string) (net.Conn, error) {
					return clientPipe, nil
				}
			}),
			WithTimeout(120*time.Millisecond),
			WithTLSConfigAndPriority(100, &tls.Config{RootCAs: certPool, ServerName: "localhost"}),
			WithAfterHook(AfterHook{
				Priority: 110,
				Hook: func(ctx context.Context, c net.Conn, addr string) (context.Context, net.Conn, error) {
					buf := make([]byte, 1)
					_, readErr := c.Read(buf)
					return ctx, c, readErr
				},
			}),
		)
		elapsed := time.Since(start)
		require.NoError(<-handshakeDone)
		require.Error(err)
		require.True(errors.Is(err, context.DeadlineExceeded) || isTimeoutError(err), "unexpected error: %v", err)
		require.Less(elapsed, time.Second)
	})

	t.Run("https proxy CONNECT failure returns promptly on backpressure", func(t *testing.T) {
		require := require.New(t)
		cert, certPool := newLocalhostTestCertificate(t)

		clientPipe, serverPipe := net.Pipe()
		defer serverPipe.Close()

		serverErrCh := make(chan error, 1)
		go func() {
			tlsServer := tls.Server(serverPipe, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tlsServer.Handshake(); err != nil {
				serverErrCh <- err
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(tlsServer))
			if err != nil {
				serverErrCh <- err
				return
			}
			req.Body.Close()
			_, err = fmt.Fprintf(tlsServer, "HTTP/1.1 403 Forbidden\r\n\r\n")
			// Stop reading after sending 403 so close_notify would backpressure.
			serverErrCh <- err
		}()

		ctx := context.WithValue(context.Background(), dialCtxKey, DialMetas{
			proxyTLSConfigKey: &tls.Config{RootCAs: certPool, ServerName: "localhost"},
		})
		start := time.Now()
		_, err := httpsProxyAfterHook(ctx, clientPipe, "10.0.0.1:7000", "localhost:443")
		elapsed := time.Since(start)
		require.NoError(<-serverErrCh)
		require.Error(err)
		require.Contains(err.Error(), "StatusCode [403]")
		require.Less(elapsed, time.Second)
	})
}

func isTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
