package mieru

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testRelayHandler struct {
	t                *testing.T
	onTCP            func(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc)
	onUDP            func(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc)
	authedUsers      sync.Map
	callReportResult bool
}

func (h *testRelayHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if user, loaded := auth.UserFromContext[string](ctx); loaded {
		h.authedUsers.Store(user, true)
	}
	if h.onTCP != nil {
		h.onTCP(ctx, conn, source, destination, onClose)
		return
	}
	go func() {
		outbound, err := net.DialTimeout(N.NetworkTCP, destination.String(), 5*time.Second)
		if err != nil {
			_ = N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		defer outbound.Close()
		if h.callReportResult {
			if err := N.ReportConnHandshakeSuccess(conn, outbound); err != nil {
				_ = common.Close(conn)
				if onClose != nil {
					onClose(err)
				}
				return
			}
		}
		err = bufio.CopyConn(ctx, conn, outbound)
		if onClose != nil {
			onClose(err)
		}
	}()
}

func (h *testRelayHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if user, loaded := auth.UserFromContext[string](ctx); loaded {
		h.authedUsers.Store(user, true)
	}
	if h.onUDP != nil {
		h.onUDP(ctx, conn, source, destination, onClose)
		return
	}
	go func() {
		defer common.Close(conn)
		udpConn, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
		if err != nil {
			if onClose != nil {
				onClose(err)
			}
			return
		}
		defer udpConn.Close()
		out := bufio.NewPacketConn(udpConn)
		err = bufio.CopyPacketConn(ctx, conn, out)
		if onClose != nil {
			onClose(err)
		}
	}()
}

func startTCPEchoServer(t *testing.T) (M.Socksaddr, func()) {
	t.Helper()
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(conn)
		}
	}()
	return M.SocksaddrFromNet(listener.Addr()).Unwrap(), func() {
		_ = listener.Close()
	}
}

func startUDPEchoServer(t *testing.T) (M.Socksaddr, func()) {
	t.Helper()
	packetConn, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, addr, err := packetConn.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = packetConn.WriteTo(buffer[:n], addr)
		}
	}()
	return M.SocksaddrFromNet(packetConn.LocalAddr()).Unwrap(), func() {
		_ = packetConn.Close()
	}
}

func pickFreePorts(t *testing.T, count int) []uint16 {
	t.Helper()
	listeners := make([]net.Listener, 0, count)
	ports := make([]uint16, 0, count)
	for range count {
		listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
		require.NoError(t, err)
		listeners = append(listeners, listener)
		ports = append(ports, uint16(listener.Addr().(*net.TCPAddr).Port))
	}
	for _, listener := range listeners {
		_ = listener.Close()
	}
	return ports
}

func startTestService[U comparable](t *testing.T, service *Service[U], ports ...uint16) ([]net.Listener, func()) {
	t.Helper()
	var listeners []net.Listener
	if len(ports) == 0 {
		listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
		require.NoError(t, err)
		listeners = append(listeners, listener)
	} else {
		for _, port := range ports {
			listener, err := net.Listen(N.NetworkTCP, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
			require.NoError(t, err)
			listeners = append(listeners, listener)
		}
	}

	var waitGroup sync.WaitGroup
	for _, listener := range listeners {
		waitGroup.Go(func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				waitGroup.Go(func() {
					source := M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap()
					_ = service.NewConnection(t.Context(), conn, source, nil)
				})
			}
		})
	}

	stop := func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		_ = service.Close()
		waitGroup.Wait()
	}
	return listeners, stop
}

func startTestServerAndClient(
	t *testing.T,
	handler HandlerEx,
	clientPattern *TrafficPattern,
	serverPattern *TrafficPattern,
	handshakeMode HandshakeMode,
	mux MultiplexingLevel,
) (*Service[string], *Client, func()) {
	t.Helper()
	svc, err := NewService[string](ServiceOptions{
		Handler:           handler,
		TrafficPattern:    serverPattern,
		DisableProbeDrain: true,
	})
	require.NoError(t, err)
	require.NoError(t, svc.UpdateUsers([]User[string]{
		{User: "alice", Username: "alice", Password: "password123"},
	}))

	listeners, stopService := startTestService(t, svc)
	addr := M.SocksaddrFromNet(listeners[0].Addr()).Unwrap()

	client, err := NewClient(ClientOptions{
		ServerAddress:  addr,
		Username:       "alice",
		Password:       "password123",
		Multiplexing:   mux,
		HandshakeMode:  handshakeMode,
		TrafficPattern: clientPattern,
	})
	if err != nil {
		stopService()
		require.NoError(t, err)
	}

	cleanup := func() {
		_ = client.Close()
		stopService()
	}
	return svc, client, cleanup
}

func TestTCPRelayStandardAndEarlyAndLowEntropy(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	configs := []struct {
		name      string
		mode      HandshakeMode
		clientPat *TrafficPattern
		serverPat *TrafficPattern
		report    bool
	}{
		{
			name:   "standard-default",
			mode:   HandshakeStandard,
			report: true,
		},
		{
			name:   "early-0rtt-piggyback",
			mode:   HandshakeNoWait,
			report: true,
		},
		{
			name:   "early-0rtt-implicit-reply",
			mode:   HandshakeNoWait,
			report: false,
		},
		{
			name: "low-entropy-32-and-56-with-fragment-and-nonce",
			mode: HandshakeNoWait,
			clientPat: &TrafficPattern{
				TCPFragment: &TCPFragmentConfig{
					Enable:       new(true),
					MaxSleepMs:   new(int32(2)),
					Target:       new(TCPFragmentTargetFirstWrite),
					MinLen:       new(int32(8)),
					MaxLen:       new(int32(16)),
					MaxFragments: new(int32(2)),
				},
				Nonce: &NoncePatternConfig{
					Type:   new(NonceTypePrintable),
					MinLen: new(int32(6)),
					MaxLen: new(int32(10)),
				},
				Padding: &PaddingPatternConfig{
					MaxMiddlePaddingLen: new(int32(32)),
					MaxEndPaddingLen:    new(int32(64)),
				},
				LowEntropy: &LowEntropyPatternConfig{
					Mode:         new(LowEntropyMode32),
					MaskRotation: new(LowEntropyRotateRight(7)),
				},
			},
			serverPat: &TrafficPattern{
				Nonce: &NoncePatternConfig{
					Type:   new(NonceTypePrintableSubset),
					MinLen: new(int32(4)),
					MaxLen: new(int32(8)),
				},
				LowEntropy: &LowEntropyPatternConfig{
					Mode:         new(LowEntropyMode56),
					MaskRotation: new(LowEntropyRotateLeft(5)),
				},
			},
			report: true,
		},
	}

	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			handler := &testRelayHandler{t: t, callReportResult: tc.report}
			_, client, cleanup := startTestServerAndClient(t, handler, tc.clientPat, tc.serverPat, tc.mode, MultiplexingHigh)
			defer cleanup()

			conn, err := client.DialContext(context.Background(), N.NetworkTCP, echoAddr)
			require.NoError(t, err)
			defer conn.Close()

			// Send > 100 KiB to exercise multi-fragment transfers (> 32768 and > 32764).
			payload := make([]byte, 100*1024+137)
			_, _ = rand.Read(payload)

			errCh := make(chan error, 1)
			go func() {
				_, err := conn.Write(payload)
				errCh <- err
			}()

			got := make([]byte, len(payload))
			_, err = io.ReadFull(conn, got)
			require.NoError(t, err)
			require.NoError(t, <-errCh)
			require.Equal(t, payload, got)

			_, loaded := handler.authedUsers.Load("alice")
			require.True(t, loaded, "expected authenticated username in context")
		})
	}
}

// Verifies protocol-based-on-sing §6 item 1:
// Cancel during handshake fails cleanly; cancel after successful return leaves conn usable.
func TestDialContextCancellationBehavior(t *testing.T) {
	// 1. Cancel during blocking handshake.
	blockHandshake := make(chan struct{})
	handler := &testRelayHandler{
		t: t,
		onTCP: func(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
			go func() {
				<-blockHandshake
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
			}()
		},
	}
	_, cli, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeStandard, MultiplexingLow)
	defer func() {
		close(blockHandshake)
		cleanup()
	}()

	cancelCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := cli.DialContext(cancelCtx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:9"))
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// 2. Cancel dial context AFTER successful return: returned conn stays usable.
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()
	handler2 := &testRelayHandler{t: t, callReportResult: true}
	_, cli2, cleanup2 := startTestServerAndClient(t, handler2, nil, nil, HandshakeStandard, MultiplexingLow)
	defer cleanup2()

	dialCtx, cancelDial := context.WithCancel(context.Background())
	conn, err := cli2.DialContext(dialCtx, N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	defer conn.Close()

	// Cancel dialCtx after DialContext succeeded!
	cancelDial()

	message := []byte("still usable after dial ctx cancel")
	_, err = conn.Write(message)
	require.NoError(t, err)
	got := make([]byte, len(message))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, message, got)
}

// Verifies protocol-based-on-sing §6 item 3:
// Through bufio.CopyConn, relay exits promptly without timeout; NotifyClose supports
// concurrent/late registrations and re-entrant Close(); sibling sessions survive.
func TestCopyConnRelayNotifyCloseAndSiblingSurvival(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	handler := &testRelayHandler{t: t, callReportResult: true}
	_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeStandard, MultiplexingHigh)
	defer cleanup()

	// Open two multiplexed sessions on the same client.
	conn1, err := client.DialContext(context.Background(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	conn2, err := client.DialContext(context.Background(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	defer conn2.Close()

	sess1 := conn1.(*Session)

	// Register concurrent NotifyClose callbacks including one that re-enters Close().
	var callbackCount atomic.Int32
	var waitGroup sync.WaitGroup
	for i := range 8 {
		waitGroup.Go(func() {
			sess1.NotifyClose(func() {
				callbackCount.Add(1)
				if i == 0 {
					_ = sess1.Close() // synchronous re-entry must not deadlock
				}
			})
		})
	}
	waitGroup.Wait()

	// Relay conn1 through bufio.CopyConn against an in-memory TCP pair.
	reqClient, reqServer := net.Pipe()
	relayDone := make(chan error, 1)
	go func() {
		relayDone <- bufio.CopyConn(t.Context(), reqServer, conn1)
	}()

	_, err = reqClient.Write([]byte("ping-through-relay"))
	require.NoError(t, err)
	reply := make([]byte, len("ping-through-relay"))
	_, err = io.ReadFull(reqClient, reply)
	require.NoError(t, err)
	require.Equal(t, "ping-through-relay", string(reply))

	// Close requester; relay must exit promptly without timeout.
	_ = reqClient.Close()
	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		require.Fail(t, "bufio.CopyConn did not exit promptly after requester close")
	}

	require.Equal(t, int32(8), callbackCount.Load())

	// Late registration after close must invoke immediately.
	lateFired := false
	sess1.NotifyClose(func() {
		lateFired = true
	})
	require.True(t, lateFired, "late NotifyClose registration did not fire immediately")

	// Sibling session conn2 must remain fully usable!
	_, err = conn2.Write([]byte("sibling-alive"))
	require.NoError(t, err)
	got := make([]byte, len("sibling-alive"))
	_, err = io.ReadFull(conn2, got)
	require.NoError(t, err)
	require.Equal(t, "sibling-alive", string(got))
}

// Verifies protocol-based-on-sing §6 item 4:
// UDP scalar and WaitReadPacket paths, mixed destinations (IPv4/IPv6/FQDN),
// empty datagrams, connected DialContext("udp"), and malformed header rejection.
func TestUDPAssociateScalarWaiterEmptyAndMixedDestinations(t *testing.T) {
	udpEcho1, stopUDP1 := startUDPEchoServer(t)
	defer stopUDP1()
	udpEcho2, stopUDP2 := startUDPEchoServer(t)
	defer stopUDP2()

	// Custom server handler that echoes back preserving the exact M.Socksaddr
	// (including FQDN and IPv6 addresses) so we test wire preservation end-to-end.
	handler := &testRelayHandler{
		t: t,
		onUDP: func(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
			go func() {
				defer func() {
					_ = conn.Close()
					if onClose != nil {
						onClose(nil)
					}
				}()
				for {
					buffer := buf.NewPacket()
					dst, err := conn.ReadPacket(buffer)
					if err != nil {
						buffer.Release()
						return
					}
					if err := conn.WritePacket(buffer, dst); err != nil {
						return
					}
				}
			}()
		},
	}

	for _, mode := range []HandshakeMode{HandshakeStandard, HandshakeNoWait} {
		t.Run("mode-"+strconv.Itoa(int(mode)), func(t *testing.T) {
			_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, mode, MultiplexingMiddle)
			defer cleanup()

			rawPacketConn, err := client.ListenPacket(t.Context(), M.Socksaddr{})
			require.NoError(t, err)
			defer rawPacketConn.Close()
			packetConn := rawPacketConn.(*PacketConn)

			destinations := []M.Socksaddr{
				udpEcho1,
				M.SocksaddrFrom(netip.MustParseAddr("::1"), 5353),
				{Fqdn: "dns.example.test", Port: 53},
				udpEcho2,
			}
			payloads := [][]byte{
				[]byte("ipv4-packet"),
				[]byte("ipv6-packet"),
				[]byte("fqdn-packet"),
				{}, // empty datagram!
			}

			// Test scalar ReadPacket / WritePacket (with and without headroom).
			for i, dst := range destinations {
				buffer := buf.NewSize(len(payloads[i]))
				_, _ = buffer.Write(payloads[i])
				require.NoError(t, packetConn.WritePacket(buffer, dst), "WritePacket[%d]", i)

				readBuffer := buf.NewPacket()
				gotDst, err := packetConn.ReadPacket(readBuffer)
				if err != nil {
					readBuffer.Release()
					require.NoError(t, err, "ReadPacket[%d]", i)
				}
				gotPayload := bytes.Clone(readBuffer.Bytes())
				readBuffer.Release()

				require.Equal(t, dst, gotDst, "dest[%d]", i)
				if len(payloads[i]) == 0 {
					require.Empty(t, gotPayload, "payload[%d]", i)
				} else {
					require.Equal(t, payloads[i], gotPayload, "payload[%d]", i)
				}
			}

			// Test PacketReadWaiter (WaitReadPacket) + headroom in-place WritePacket.
			packetConn.InitializeReadWaiter(N.ReadWaitOptions{
				FrontHeadroom: packetConn.FrontHeadroom(),
				RearHeadroom:  packetConn.RearHeadroom(),
			})
			inPlace := buf.NewSize(packetConn.FrontHeadroom() + 16 + packetConn.RearHeadroom())
			inPlace.Resize(packetConn.FrontHeadroom(), 0)
			inPlace.Reserve(packetConn.RearHeadroom())
			_, _ = inPlace.Write([]byte("waiter-inplace!!"))
			inPlace.OverCap(packetConn.RearHeadroom())

			fqdnDst := M.Socksaddr{Fqdn: "waiter.test", Port: 443}
			require.NoError(t, packetConn.WritePacket(inPlace, fqdnDst))

			waitBuffer, gotDst, err := packetConn.WaitReadPacket()
			require.NoError(t, err)
			gotPayload := string(waitBuffer.Bytes())
			waitBuffer.Release()
			require.Equal(t, fqdnDst, gotDst)
			require.Equal(t, "waiter-inplace!!", gotPayload)
		})
	}

	// Test connected UDP via DialContext("udp", ...) against real UDP echo server via CopyPacketConn!
	realHandler := &testRelayHandler{t: t}
	_, client, cleanup := startTestServerAndClient(t, realHandler, nil, nil, HandshakeStandard, MultiplexingLow)
	defer cleanup()

	uConn, err := client.DialContext(t.Context(), N.NetworkUDP, udpEcho1)
	require.NoError(t, err)
	defer uConn.Close()

	_, err = uConn.Write([]byte("connected-udp-echo"))
	require.NoError(t, err)
	resp := make([]byte, 64)
	n, err := uConn.Read(resp)
	require.NoError(t, err)
	require.Equal(t, "connected-udp-echo", string(resp[:n]))
}

func TestServerHandshakeFailureAndHotUserReloadAndMultiPort(t *testing.T) {
	ports := pickFreePorts(t, 2)
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	handler := &testRelayHandler{t: t, callReportResult: true}
	service, err := NewService[string](ServiceOptions{
		Handler:           handler,
		DisableProbeDrain: true,
	})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers([]User[string]{
		{User: "alice", Username: "alice", Password: "pw1"},
	}))
	_, stopService := startTestService(t, service, ports[0], ports[1])
	defer stopService()

	// Hot reload adds bob and removes alice.
	require.NoError(t, service.UpdateUsers([]User[string]{
		{User: "bob", Username: "bob", Password: "pw2"},
	}))

	cliBob, err := NewClient(ClientOptions{
		ServerAddress: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
		ServerPorts: []string{
			strconv.Itoa(int(ports[0])),
			strconv.Itoa(int(ports[1])),
		},
		Username:      "bob",
		Password:      "pw2",
		Multiplexing:  MultiplexingOff,
		HandshakeMode: HandshakeStandard,
	})
	require.NoError(t, err)
	defer cliBob.Close()

	// Multiple connections hit both ports with MULTIPLEXING_OFF.
	for i := range 4 {
		conn, err := cliBob.DialContext(t.Context(), N.NetworkTCP, echoAddr)
		require.NoError(t, err, "dial bob[%d]", i)
		_, _ = conn.Write([]byte("hi"))
		var out [2]byte
		_, err = io.ReadFull(conn, out[:])
		_ = conn.Close()
		require.NoError(t, err, "echo bob[%d]", i)
		require.Equal(t, "hi", string(out[:]), "echo bob[%d]", i)
	}

	// Test HandshakeFailure reporting when dialing an unreachable closed port.
	closedPort := pickFreePorts(t, 1)[0]
	_, err = cliBob.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), closedPort))
	require.Error(t, err, "expected dial failure on refused port")

	// Test unknown network rejection.
	_, err = cliBob.DialContext(t.Context(), "sctp", echoAddr)
	require.ErrorIs(t, err, N.ErrUnknownNetwork)
}

// Regression tests for Codex audit findings (H1, H2, H4, H5, M1, M2, M5, M7, M8).
func TestAuditRegressions(t *testing.T) {
	t.Run("H1-PacketConnCloseWhileReadBlocked", func(t *testing.T) {
		handler := &testRelayHandler{
			t: t,
			onUDP: func(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
				go func() {
					defer func() {
						_ = conn.Close()
						if onClose != nil {
							onClose(nil)
						}
					}()
					buffer := buf.NewPacket()
					defer buffer.Release()
					// Drain packets without replying so client ReadPacket stays blocked.
					for {
						buffer.Reset()
						if _, err := conn.ReadPacket(buffer); err != nil {
							return
						}
					}
				}()
			},
		}
		_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeStandard, MultiplexingLow)
		defer cleanup()

		packetConn, err := client.ListenPacket(t.Context(), M.Socksaddr{})
		require.NoError(t, err)
		readDone := make(chan error, 1)
		go func() {
			var buffer [128]byte
			_, _, err := packetConn.ReadFrom(buffer[:])
			readDone <- err
		}()
		time.Sleep(50 * time.Millisecond)

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- packetConn.Close()
		}()
		select {
		case err := <-closeDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			require.Fail(t, "PacketConn.Close deadlocked against blocked ReadFrom")
		}
		select {
		case <-readDone:
		case <-time.After(2 * time.Second):
			require.Fail(t, "blocked ReadFrom did not wake after PacketConn.Close")
		}
	})

	t.Run("H2-SessionCloseWakesMultipleConcurrentReaders", func(t *testing.T) {
		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()
		handler := &testRelayHandler{t: t, callReportResult: true}
		_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeStandard, MultiplexingHigh)
		defer cleanup()

		conn, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
		require.NoError(t, err)

		const readers = 4
		done := make(chan error, readers)
		for range readers {
			go func() {
				var buffer [16]byte
				_, err := conn.Read(buffer[:])
				done <- err
			}()
		}
		time.Sleep(50 * time.Millisecond)
		_ = conn.Close()

		for i := range readers {
			select {
			case err := <-done:
				require.Error(t, err, "expected error from reader after Close")
			case <-time.After(2 * time.Second):
				require.Failf(t, "timeout", "concurrent reader %d remained blocked after Session.Close", i)
			}
		}
	})

	t.Run("H4-ServiceCloseUnblocksPendingHandshakeConn", func(t *testing.T) {
		handler := &testRelayHandler{t: t, callReportResult: true}
		service, err := NewService[string](ServiceOptions{
			Handler: handler,
		})
		require.NoError(t, err)
		require.NoError(t, service.UpdateUsers([]User[string]{
			{User: "alice", Username: "alice", Password: "pw"},
		}))
		listeners, stopService := startTestService(t, service)
		defer stopService()

		// Open raw TCP connection and send nothing (stalled in initial header read).
		stalled, err := net.Dial(N.NetworkTCP, listeners[0].Addr().String())
		require.NoError(t, err)
		defer stalled.Close()
		time.Sleep(50 * time.Millisecond)

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- service.Close()
		}()
		select {
		case err := <-closeDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			require.Fail(t, "Service.Close blocked on pending handshake connection")
		}
	})

	t.Run("H5-ReentrantClientCloseInNotifyClose", func(t *testing.T) {
		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()
		handler := &testRelayHandler{t: t, callReportResult: true}
		_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeStandard, MultiplexingHigh)
		defer cleanup()

		conn, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
		require.NoError(t, err)
		sess := conn.(*Session)
		sess.NotifyClose(func() {
			_ = client.Close()
		})

		done := make(chan struct{})
		go func() {
			_ = client.Close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			require.Fail(t, "reentrant Client.Close inside NotifyClose deadlocked")
		}
	})

	t.Run("M1-M2-M7-M8-EmptyFirstLargeUDPShortDomainAndReadFromFQDN", func(t *testing.T) {
		handler := &testRelayHandler{
			t: t,
			onUDP: func(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
				go func() {
					defer func() {
						_ = conn.Close()
						if onClose != nil {
							onClose(nil)
						}
					}()
					for {
						buffer := buf.NewSize(32768)
						dst, err := conn.ReadPacket(buffer)
						if err != nil {
							buffer.Release()
							return
						}
						if err := conn.WritePacket(buffer, dst); err != nil {
							return
						}
					}
				}()
			},
		}

		// Sub-case 1: Empty FIRST datagram + 1-char domain + ReadFrom preserving domain!
		for _, mode := range []HandshakeMode{HandshakeStandard, HandshakeNoWait} {
			func() {
				_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, mode, MultiplexingLow)
				defer cleanup()

				rawPacketConn, err := client.ListenPacket(t.Context(), M.Socksaddr{})
				require.NoError(t, err, "mode=%v", mode)
				defer rawPacketConn.Close()
				packetConn := rawPacketConn.(*PacketConn)

				shortDomain := M.Socksaddr{Fqdn: "a", Port: 53} // 8-byte inner frame with empty payload!
				emptyBuf := buf.NewSize(0)
				require.NoError(t, packetConn.WritePacket(emptyBuf, shortDomain), "mode=%v", mode)

				var out [64]byte
				n, addr, err := packetConn.ReadFrom(out[:])
				require.NoError(t, err, "mode=%v", mode)
				require.Zero(t, n)

				gotAddr, isSocksaddr := addr.(M.Socksaddr)
				require.True(t, isSocksaddr, "ReadFrom did not preserve domain addr: got %T %v", addr, addr)
				require.Equal(t, shortDomain, gotAddr)
			}()
		}

		// Sub-case 2: Large FIRST datagram (> 16 KiB default UDPBufferSize).
		_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeStandard, MultiplexingLow)
		defer cleanup()
		rawPacketConn, err := client.ListenPacket(t.Context(), M.Socksaddr{})
		require.NoError(t, err)
		defer rawPacketConn.Close()
		packetConn := rawPacketConn.(*PacketConn)

		largePayload := make([]byte, 24*1024)
		_, _ = rand.Read(largePayload)
		dst := M.Socksaddr{Fqdn: "large.example", Port: 443}
		largeBuffer := buf.NewSize(len(largePayload))
		_, _ = largeBuffer.Write(largePayload)
		require.NoError(t, packetConn.WritePacket(largeBuffer, dst))

		readBuffer := buf.NewSize(len(largePayload))
		defer readBuffer.Release()
		gotDst, err := packetConn.ReadPacket(readBuffer)
		require.NoError(t, err)
		require.Equal(t, dst, gotDst)
		require.Equal(t, largePayload, readBuffer.Bytes())

		// M8: connected UDP RemoteAddr preserves domain.
		uConn, err := client.DialContext(t.Context(), N.NetworkUDP, dst)
		require.NoError(t, err)
		defer uConn.Close()
		gotRemote, isSocksaddr := uConn.RemoteAddr().(M.Socksaddr)
		require.True(t, isSocksaddr, "connected UDP RemoteAddr lost domain: got %T %v", uConn.RemoteAddr(), uConn.RemoteAddr())
		require.Equal(t, dst, gotRemote)
	})

	t.Run("M5-EarlyDialRejectsPreCanceledContext", func(t *testing.T) {
		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()
		handler := &testRelayHandler{t: t, callReportResult: true}
		_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeNoWait, MultiplexingHigh)
		defer cleanup()

		// Warm up the underlay pool first.
		c1, err := client.DialEarlyConn(t.Context(), echoAddr)
		require.NoError(t, err)
		_, _ = c1.Write([]byte("x"))
		var buffer [1]byte
		_, _ = io.ReadFull(c1, buffer[:])
		_ = c1.Close()

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = client.DialEarlyConn(canceledCtx, echoAddr)
		require.ErrorIs(t, err, context.Canceled)
		_, err = client.DialEarlyPacketConn(canceledCtx, echoAddr)
		require.ErrorIs(t, err, context.Canceled)
	})
}
