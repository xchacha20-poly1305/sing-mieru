package mieru

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type genericRelayHandler[U comparable] struct {
	authedUsers sync.Map
	onTCP       func(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc)
	onUDP       func(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc)
}

func (h *genericRelayHandler[U]) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if user, loaded := auth.UserFromContext[U](ctx); loaded {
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
		if err := N.ReportConnHandshakeSuccess(conn, outbound); err != nil {
			_ = common.Close(conn)
			if onClose != nil {
				onClose(err)
			}
			return
		}
		err = bufio.CopyConn(ctx, conn, outbound)
		if onClose != nil {
			onClose(err)
		}
	}()
}

func (h *genericRelayHandler[U]) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if user, loaded := auth.UserFromContext[U](ctx); loaded {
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

func TestServiceEmptyInitialUsersAndUpdateUsersValidation(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	handler := &genericRelayHandler[int]{}
	service, err := NewService[int](ServiceOptions{
		Handler:           handler,
		DisableProbeDrain: true,
	})
	require.NoError(t, err, "NewService should allow 0 initial users")

	listeners, stopService := startTestService(t, service)
	defer stopService()
	serverAddr := M.SocksaddrFromNet(listeners[0].Addr()).Unwrap()

	// With 0 users loaded, authentication must fail.
	clientAlice, err := NewClient(ClientOptions{
		ServerAddress: serverAddr,
		Username:      "alice",
		Password:      "secret-alice",
		Multiplexing:  MultiplexingOff,
		HandshakeMode: HandshakeStandard,
	})
	require.NoError(t, err)
	defer clientAlice.Close()

	_, err = clientAlice.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.Error(t, err, "expected dial failure when service has 0 users")

	// Validation errors in UpdateUsers must be explicit.
	require.ErrorIs(t, service.UpdateUsers([]User[int]{
		{User: 1, Username: "", Password: "pw"},
	}), ErrInvalidUsername)
	require.ErrorIs(t, service.UpdateUsers([]User[int]{
		{User: 1, Username: strings.Repeat("a", maxUsernameLen+1), Password: "pw"},
	}), ErrInvalidUsername)
	require.ErrorIs(t, service.UpdateUsers([]User[int]{
		{User: 1, Username: "alice", Password: ""},
	}), ErrInvalidPassword)
	require.ErrorIs(t, service.UpdateUsers([]User[int]{
		{User: 1, Username: "alice", Password: strings.Repeat("p", maxPasswordLen+1)},
	}), ErrInvalidPassword)
	require.ErrorIs(t, service.UpdateUsers([]User[int]{
		{User: 1, Username: "alice", HashedPassword: "not-valid-hex"},
	}), ErrInvalidPassword)
	require.ErrorIs(t, service.UpdateUsers([]User[int]{
		{User: 1, Username: "alice", Password: "pw1"},
		{User: 2, Username: "alice", Password: "pw2"},
	}), ErrDuplicateUser)

	// Load two valid users (one plaintext password, one hex HashedPassword).
	bobHash := HashPassword("bob", "secret-bob")
	require.NoError(t, service.UpdateUsers([]User[int]{
		{User: 42, Username: "alice", Password: "secret-alice"},
		{User: 99, Username: "bob", HashedPassword: hex.EncodeToString(bobHash[:])},
	}))

	// A subsequent invalid UpdateUsers must leave the active user table intact.
	require.ErrorIs(t, service.UpdateUsers([]User[int]{
		{User: 7, Username: "charlie", Password: ""},
	}), ErrInvalidPassword)

	// Both alice (User ID 42) and bob (User ID 99) must authenticate and pass U in context.
	connA, err := clientAlice.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	_, err = connA.Write([]byte("hello-alice"))
	require.NoError(t, err)
	gotA := make([]byte, len("hello-alice"))
	_, err = io.ReadFull(connA, gotA)
	require.NoError(t, err)
	require.Equal(t, "hello-alice", string(gotA))
	_ = connA.Close()
	_, loaded := handler.authedUsers.Load(42)
	require.True(t, loaded, "expected generic user ID 42 in auth context")

	clientBob, err := NewClient(ClientOptions{
		ServerAddress:  serverAddr,
		Username:       "bob",
		HashedPassword: hex.EncodeToString(bobHash[:]),
		Multiplexing:   MultiplexingOff,
		HandshakeMode:  HandshakeStandard,
	})
	require.NoError(t, err)
	defer clientBob.Close()

	connB, err := clientBob.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	_, err = connB.Write([]byte("hello-bob"))
	require.NoError(t, err)
	gotB := make([]byte, len("hello-bob"))
	_, err = io.ReadFull(connB, gotB)
	require.NoError(t, err)
	require.Equal(t, "hello-bob", string(gotB))
	_ = connB.Close()
	_, loaded = handler.authedUsers.Load(99)
	require.True(t, loaded, "expected generic user ID 99 in auth context")

	// Empty UpdateUsers clears all users cleanly.
	require.NoError(t, service.UpdateUsers(nil))
	_, err = clientAlice.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.Error(t, err, "expected dial failure after clearing users")
}

func TestServiceNewConnectionOnCloseContract(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	handler := &testRelayHandler{t: t, callReportResult: true}
	service, err := NewService[string](ServiceOptions{
		Handler:           handler,
		DisableProbeDrain: true,
	})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers([]User[string]{
		{User: "alice", Username: "alice", Password: "pw"},
	}))
	defer service.Close()

	source := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 12345)

	t.Run("AuthFailureDoesNotCallOnClose", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()

		var onCloseCalls atomic.Int32
		errCh := make(chan error, 1)
		go func() {
			errCh <- service.NewConnection(t.Context(), c2, source, func(err error) {
				onCloseCalls.Add(1)
			})
		}()

		garbage := make([]byte, nonceSize+metadataSize+aeadOverhead)
		_, _ = rand.Read(garbage)
		_, _ = c1.Write(garbage)

		err := <-errCh
		require.ErrorIs(t, err, ErrDecryptFailed)
		require.Zero(t, onCloseCalls.Load(), "onClose must not be called on pre-takeover auth failure")
	})

	t.Run("TruncatedHeaderDoesNotCallOnClose", func(t *testing.T) {
		c1, c2 := net.Pipe()
		var onCloseCalls atomic.Int32
		errCh := make(chan error, 1)
		go func() {
			errCh <- service.NewConnection(t.Context(), c2, source, func(err error) {
				onCloseCalls.Add(1)
			})
		}()

		_, _ = c1.Write([]byte{1, 2, 3})
		_ = c1.Close()

		err := <-errCh
		require.Error(t, err)
		require.Zero(t, onCloseCalls.Load(), "onClose must not be called on pre-takeover read failure")
	})

	t.Run("NormalTakeoverCallsOnCloseOnceAndReturnsNil", func(t *testing.T) {
		listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()

		var onCloseCalls atomic.Int32
		var onCloseErr atomic.Pointer[error]
		serveDone := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				serveDone <- err
				return
			}
			serveDone <- service.NewConnection(t.Context(), conn, M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap(), func(err error) {
				onCloseCalls.Add(1)
				onCloseErr.Store(&err)
			})
		}()

		client, err := NewClient(ClientOptions{
			ServerAddress: M.SocksaddrFromNet(listener.Addr()).Unwrap(),
			Username:      "alice",
			Password:      "pw",
			Multiplexing:  MultiplexingOff,
			HandshakeMode: HandshakeStandard,
		})
		require.NoError(t, err)

		conn, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
		require.NoError(t, err)
		_, err = conn.Write([]byte("ok"))
		require.NoError(t, err)
		var out [2]byte
		_, err = io.ReadFull(conn, out[:])
		require.NoError(t, err)
		require.Equal(t, "ok", string(out[:]))
		_ = conn.Close()
		_ = client.Close()

		select {
		case err := <-serveDone:
			require.NoError(t, err, "NewConnection must return nil after underlay takeover")
		case <-time.After(3 * time.Second):
			require.Fail(t, "NewConnection did not exit after client close")
		}
		require.Equal(t, int32(1), onCloseCalls.Load(), "onClose must be called exactly once")
		require.NotNil(t, onCloseErr.Load())
		require.NoError(t, *onCloseErr.Load(), "clean close should pass nil error to onClose")
	})

	t.Run("ReplayDoesNotCallOnClose", func(t *testing.T) {
		// Record the first header bytes of a valid client handshake and replay them.
		listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()

		var recordedHeader [nonceSize + metadataSize + aeadOverhead]byte
		headerCaptured := make(chan struct{})
		firstDone := make(chan error, 1)

		go func() {
			rawConn, err := listener.Accept()
			if err != nil {
				firstDone <- err
				return
			}
			var bufCapture bytes.Buffer
			teeConn := &recordingReadConn{
				Conn:  rawConn,
				buf:   &bufCapture,
				limit: len(recordedHeader),
				onFull: func() {
					copy(recordedHeader[:], bufCapture.Bytes())
					close(headerCaptured)
				},
			}
			firstDone <- service.NewConnection(t.Context(), teeConn, M.SocksaddrFromNet(rawConn.RemoteAddr()).Unwrap(), nil)
		}()

		client, err := NewClient(ClientOptions{
			ServerAddress: M.SocksaddrFromNet(listener.Addr()).Unwrap(),
			Username:      "alice",
			Password:      "pw",
			Multiplexing:  MultiplexingOff,
			HandshakeMode: HandshakeStandard,
		})
		require.NoError(t, err)
		conn, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
		require.NoError(t, err)
		<-headerCaptured
		_ = conn.Close()
		_ = client.Close()
		require.NoError(t, <-firstDone)

		// Replay the exact captured header to svc.NewConnection.
		p1, p2 := net.Pipe()
		defer p1.Close()
		var replayOnClose atomic.Int32
		replayErrCh := make(chan error, 1)
		go func() {
			replayErrCh <- service.NewConnection(t.Context(), p2, source, func(err error) {
				replayOnClose.Add(1)
			})
		}()
		_, _ = p1.Write(recordedHeader[:])

		require.ErrorIs(t, <-replayErrCh, ErrReplayDetected)
		require.Zero(t, replayOnClose.Load(), "onClose must not be called on replay failure")
	})

	t.Run("ClosedServiceDoesNotCallOnClose", func(t *testing.T) {
		closedService, err := NewService[string](ServiceOptions{
			Handler:           handler,
			DisableProbeDrain: true,
		})
		require.NoError(t, err)
		require.NoError(t, closedService.Close())

		c1, c2 := net.Pipe()
		defer c1.Close()
		var onCloseCalls atomic.Int32
		err = closedService.NewConnection(t.Context(), c2, source, func(err error) {
			onCloseCalls.Add(1)
		})
		require.ErrorIs(t, err, ErrServiceClosed)
		require.Zero(t, onCloseCalls.Load())
	})
}

type recordingReadConn struct {
	net.Conn
	buf      *bytes.Buffer
	limit    int
	onFull   func()
	notified bool
}

func (c *recordingReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.notified {
		need := c.limit - c.buf.Len()
		if need > 0 {
			take := min(n, need)
			_, _ = c.buf.Write(p[:take])
			if c.buf.Len() >= c.limit {
				c.notified = true
				if c.onFull != nil {
					c.onFull()
				}
			}
		}
	}
	return n, err
}

func TestTimeFuncClockInjection(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	// Shift both client and service clocks by +10 hours from wall clock.
	var offsetNs atomic.Int64
	offsetNs.Store(int64(10 * time.Hour))
	shiftedClock := func() time.Time {
		return time.Now().Add(time.Duration(offsetNs.Load()))
	}

	handler := &testRelayHandler{t: t, callReportResult: true}
	service, err := NewService[string](ServiceOptions{
		Handler:           handler,
		DisableProbeDrain: true,
		TimeFunc:          shiftedClock,
	})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers([]User[string]{
		{User: "alice", Username: "alice", Password: "pw"},
	}))
	listeners, stopService := startTestService(t, service)
	defer stopService()
	serverAddr := M.SocksaddrFromNet(listeners[0].Addr()).Unwrap()

	// 1. Synced shifted clock succeeds even though wall clock is 10h behind.
	cliSynced, err := NewClient(ClientOptions{
		ServerAddress: serverAddr,
		Username:      "alice",
		Password:      "pw",
		Multiplexing:  MultiplexingOff,
		HandshakeMode: HandshakeStandard,
		TimeFunc:      shiftedClock,
	})
	require.NoError(t, err)
	defer cliSynced.Close()

	conn, err := cliSynced.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	_, err = conn.Write([]byte("ntp-synced"))
	require.NoError(t, err)
	got := make([]byte, len("ntp-synced"))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, "ntp-synced", string(got))
	_ = conn.Close()

	// 2. Client using unshifted wall clock (10h off from service) must be rejected.
	cliSkewed, err := NewClient(ClientOptions{
		ServerAddress: serverAddr,
		Username:      "alice",
		Password:      "pw",
		Multiplexing:  MultiplexingOff,
		HandshakeMode: HandshakeStandard,
		TimeFunc:      time.Now,
	})
	require.NoError(t, err)
	defer cliSkewed.Close()

	_, err = cliSkewed.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.Error(t, err, "client with mismatched clock must be rejected")
}

func TestClientServerAddressAndServerPorts(t *testing.T) {
	// Unit-level validation for ServerAddress + ServerPorts formats.
	validCases := []struct {
		name  string
		addr  M.Socksaddr
		ports []string
		want  []uint16
	}{
		{
			name: "single-port-from-address",
			addr: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 8443),
			want: nil,
		},
		{
			name:  "single-port-entry",
			addr:  M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
			ports: []string{"443"},
			want:  []uint16{443},
		},
		{
			name:  "colon-range",
			addr:  M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
			ports: []string{"10000:10002"},
			want:  []uint16{10000, 10001, 10002},
		},
		{
			name:  "mixed-deduplicated",
			addr:  M.ParseSocksaddrHostPort("example.com", 0),
			ports: []string{"443", "1000:1002", "1001:1003"},
			want:  []uint16{443, 1000, 1001, 1002, 1003},
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(ClientOptions{
				ServerAddress: tc.addr,
				ServerPorts:   tc.ports,
				Username:      "alice",
				Password:      "pw",
			})
			require.NoError(t, err)
			require.Equal(t, tc.want, client.serverPorts)
			_ = client.Close()
		})
	}

	invalidCases := []struct {
		name  string
		addr  M.Socksaddr
		ports []string
	}{
		{name: "missing-address"},
		{name: "zero-port-no-server-ports", addr: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0)},
		{name: "empty-entry", addr: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0), ports: []string{""}},
		{name: "mixed-separators", addr: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0), ports: []string{"1000:1002-1003"}},
		{name: "reversed-colon-range", addr: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0), ports: []string{"2000:1000"}},
		{name: "reversed-dash-range", addr: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0), ports: []string{"2000-1000"}},
		{name: "port-out-of-range", addr: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0), ports: []string{"70000"}},
		{name: "port-zero", addr: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0), ports: []string{"0"}},
	}
	for _, tc := range invalidCases {
		t.Run("invalid-"+tc.name, func(t *testing.T) {
			_, err := NewClient(ClientOptions{
				ServerAddress: tc.addr,
				ServerPorts:   tc.ports,
				Username:      "alice",
				Password:      "pw",
			})
			require.ErrorIs(t, err, ErrInvalidServerAddress)
		})
	}

	// End-to-end dial with colon range across two adjacent listeners.
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	var basePort uint16
	var listener1, listener2 net.Listener
	for port := uint16(20000); port < 25000; port++ {
		l1, err := net.Listen(N.NetworkTCP, fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		l2, err := net.Listen(N.NetworkTCP, fmt.Sprintf("127.0.0.1:%d", port+1))
		if err != nil {
			_ = l1.Close()
			continue
		}
		basePort, listener1, listener2 = port, l1, l2
		break
	}
	require.NotZero(t, basePort, "failed to bind two adjacent ports")

	handler := &testRelayHandler{t: t, callReportResult: true}
	service, err := NewService[string](ServiceOptions{Handler: handler, DisableProbeDrain: true})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers([]User[string]{{User: "alice", Username: "alice", Password: "pw"}}))

	ctx, cancel := context.WithCancel(t.Context())
	var waitGroup sync.WaitGroup
	for _, listener := range []net.Listener{listener1, listener2} {
		waitGroup.Go(func() {
			for {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				waitGroup.Go(func() {
					_ = service.NewConnection(ctx, c, M.SocksaddrFromNet(c.RemoteAddr()).Unwrap(), nil)
				})
			}
		})
	}
	defer func() {
		cancel()
		_ = listener1.Close()
		_ = listener2.Close()
		_ = service.Close()
		waitGroup.Wait()
	}()

	portSpec := fmt.Sprintf("%d:%d", basePort, basePort+1)
	client, err := NewClient(ClientOptions{
		ServerAddress: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
		ServerPorts:   []string{portSpec},
		Username:      "alice",
		Password:      "pw",
		Multiplexing:  MultiplexingOff,
	})
	require.NoError(t, err)
	conn, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err, "spec=%s", portSpec)
	_, err = conn.Write([]byte("range"))
	require.NoError(t, err)
	var out [5]byte
	_, err = io.ReadFull(conn, out[:])
	require.NoError(t, err)
	require.Equal(t, "range", string(out[:]))
	_ = conn.Close()
	_ = client.Close()
}

func TestClientLifecycleResetIdleAndLazyTimer(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	handler := &testRelayHandler{t: t, callReportResult: true}
	service, err := NewService[string](ServiceOptions{Handler: handler, DisableProbeDrain: true})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers([]User[string]{{User: "alice", Username: "alice", Password: "pw"}}))
	listeners, stopService := startTestService(t, service)
	defer stopService()
	serverAddr := M.SocksaddrFromNet(listeners[0].Addr()).Unwrap()

	client, err := NewClient(ClientOptions{
		ServerAddress: serverAddr,
		Username:      "alice",
		Password:      "pw",
		Multiplexing:  MultiplexingHigh,
		HandshakeMode: HandshakeStandard,
	})
	require.NoError(t, err)
	defer client.Close()

	client.access.Lock()
	require.Nil(t, client.maintenanceTimer, "NewClient must not start maintenance timer eagerly")
	require.Empty(t, client.underlays)
	client.access.Unlock()

	conn1, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	client.access.Lock()
	require.NotNil(t, client.maintenanceTimer, "expected maintenance timer while underlays exist")
	require.Len(t, client.underlays, 1)
	client.access.Unlock()

	// CloseIdleConnections while session is active must keep the active underlay open.
	client.CloseIdleConnections()
	client.access.Lock()
	require.Len(t, client.underlays, 1, "active underlay must not be closed by CloseIdleConnections")
	client.access.Unlock()

	// Close session -> underlay becomes idle -> CloseIdleConnections removes it and stops timer.
	_ = conn1.Close()
	client.CloseIdleConnections()
	require.Eventually(t, func() bool {
		client.access.Lock()
		defer client.access.Unlock()
		return len(client.underlays) == 0 && client.maintenanceTimer == nil
	}, 2*time.Second, 10*time.Millisecond, "idle transport must close and stop the timer after flushing")

	client.SetKeepIdleConnections(false)
	conn2, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	client.access.Lock()
	require.Len(t, client.underlays, 1)
	client.access.Unlock()

	_ = conn2.Close()
	require.Eventually(t, func() bool {
		client.access.Lock()
		defer client.access.Unlock()
		return len(client.underlays) == 0 && client.maintenanceTimer == nil
	}, 2*time.Second, 20*time.Millisecond, "SetKeepIdleConnections(false) should close idle underlay on session close")

	// Re-enabling SetKeepIdleConnections(true) keeps idle underlays pooled again.
	client.SetKeepIdleConnections(true)
	conn3, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	_ = conn3.Close()
	time.Sleep(50 * time.Millisecond)
	client.access.Lock()
	require.Len(t, client.underlays, 1, "SetKeepIdleConnections(true) should retain idle underlay")
	client.access.Unlock()

	conn4, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	client.Reset()
	client.access.Lock()
	require.Empty(t, client.underlays)
	require.Nil(t, client.maintenanceTimer)
	client.access.Unlock()
	_ = conn4.Close()

	// Subsequent dial after Reset() must succeed!
	conn5, err := client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.NoError(t, err)
	_, err = conn5.Write([]byte("after-reset"))
	require.NoError(t, err)
	got := make([]byte, len("after-reset"))
	_, err = io.ReadFull(conn5, got)
	require.NoError(t, err)
	require.Equal(t, "after-reset", string(got))
	_ = conn5.Close()

	require.NoError(t, client.Close())
	client.access.Lock()
	require.Nil(t, client.maintenanceTimer)
	client.access.Unlock()
	_, err = client.DialContext(t.Context(), N.NetworkTCP, echoAddr)
	require.ErrorIs(t, err, ErrClientClosed)
}

func TestServerLazyConn0RTTSniffThenReject(t *testing.T) {
	for _, useReadBuffer := range []bool{false, true} {
		name := "Read"
		if useReadBuffer {
			name = "ReadBuffer"
		}
		t.Run(name, func(t *testing.T) {
			sniffedCh := make(chan string, 1)
			hfErrCh := make(chan error, 1)

			handler := &testRelayHandler{
				t: t,
				onTCP: func(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
					go func() {
						var sniffed string
						if useReadBuffer {
							b := buf.NewSize(64)
							err := conn.(N.ExtendedConn).ReadBuffer(b)
							if err == nil {
								sniffed = string(b.Bytes())
							}
							b.Release()
						} else {
							var tmp [64]byte
							n, err := conn.Read(tmp[:])
							if err == nil {
								sniffed = string(tmp[:n])
							}
						}
						sniffedCh <- sniffed
						// Reject AFTER sniffing cached 0-RTT payload: HandshakeFailure must still succeed!
						hfErr := conn.(N.HandshakeFailure).HandshakeFailure(syscall.ECONNREFUSED)
						hfErrCh <- hfErr
						_ = conn.Close()
						if onClose != nil {
							onClose(syscall.ECONNREFUSED)
						}
					}()
				},
			}

			_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeNoWait, MultiplexingLow)
			defer cleanup()

			conn, err := client.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
			require.NoError(t, err)
			defer conn.Close()

			const payload = "GET /sniff-me HTTP/1.1\r\n"
			_, err = conn.Write([]byte(payload))
			require.NoError(t, err)

			// Verify server sniffed the cached 0-RTT payload and HandshakeFailure returned nil (wrote SOCKS5 error reply).
			require.Equal(t, payload, <-sniffedCh)
			require.NoError(t, <-hfErrCh, "HandshakeFailure after sniffing cached payload must send SOCKS5 failure reply")

			// Client Read must see the SOCKS5 rejection code, not EOF or success.
			var reply [16]byte
			_, err = conn.Read(reply[:])
			require.Error(t, err)
			require.Contains(t, err.Error(), "socks5 request rejected")
		})
	}
}

func TestPacketConnNeedAdditionalReadDeadlineAndUDPTimeout(t *testing.T) {
	udpEcho, stopUDPEcho := startUDPEchoServer(t)
	defer stopUDPEcho()

	t.Run("IdleTimeoutViaCanceler", func(t *testing.T) {
		ctxCanceled := make(chan error, 1)
		relayExited := make(chan error, 1)

		handler := &testRelayHandler{
			t: t,
			onUDP: func(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
				go func() {
					<-ctx.Done()
					ctxCanceled <- context.Cause(ctx)
				}()
				go func() {
					defer common.Close(conn)
					udpConn, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
					if err != nil {
						relayExited <- err
						if onClose != nil {
							onClose(err)
						}
						return
					}
					defer udpConn.Close()
					err = bufio.CopyPacketConn(ctx, conn, bufio.NewPacketConn(udpConn))
					relayExited <- err
					if onClose != nil {
						onClose(err)
					}
				}()
			},
		}

		service, err := NewService[string](ServiceOptions{
			Handler:           handler,
			UDPTimeout:        250 * time.Millisecond,
			DisableProbeDrain: true,
		})
		require.NoError(t, err)
		require.NoError(t, service.UpdateUsers([]User[string]{{User: "alice", Username: "alice", Password: "pw"}}))
		lns, stopSvc := startTestService(t, service)
		defer stopSvc()

		client, err := NewClient(ClientOptions{
			ServerAddress: M.SocksaddrFromNet(lns[0].Addr()).Unwrap(),
			Username:      "alice",
			Password:      "pw",
			Multiplexing:  MultiplexingLow,
			HandshakeMode: HandshakeStandard,
		})
		require.NoError(t, err)
		defer client.Close()

		rawPacketConn, err := client.ListenPacket(t.Context(), M.Socksaddr{})
		require.NoError(t, err)
		defer rawPacketConn.Close()
		packetConn := rawPacketConn.(*PacketConn)
		require.True(t, packetConn.NeedAdditionalReadDeadline())
		require.True(t, deadline.NeedAdditionalReadDeadline(packetConn))

		// Exchange one packet to confirm relay is live.
		buffer := buf.NewSize(4)
		_, _ = buffer.Write([]byte("ping"))
		require.NoError(t, packetConn.WritePacket(buffer, udpEcho))

		readBuffer := buf.NewPacket()
		_, err = packetConn.ReadPacket(readBuffer)
		require.NoError(t, err)
		require.Equal(t, "ping", string(readBuffer.Bytes()))
		readBuffer.Release()

		// Now go idle; canceler.NewPacketConn must cancel ctx and end CopyPacketConn promptly.
		select {
		case err := <-ctxCanceled:
			require.Error(t, err, "expected canceler context cancellation on UDP idle timeout")
		case <-time.After(3 * time.Second):
			require.Fail(t, "UDP canceler did not cancel context after idle timeout")
		}
		select {
		case <-relayExited:
		case <-time.After(3 * time.Second):
			require.Fail(t, "UDP relay did not exit after idle timeout")
		}
	})

	t.Run("FirstPacketTimeout", func(t *testing.T) {
		var handlerCalled atomic.Bool
		handler := &testRelayHandler{
			t: t,
			onUDP: func(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
				handlerCalled.Store(true)
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
			},
		}

		service, err := NewService[string](ServiceOptions{
			Handler:           handler,
			UDPTimeout:        200 * time.Millisecond,
			DisableProbeDrain: true,
		})
		require.NoError(t, err)
		require.NoError(t, service.UpdateUsers([]User[string]{{User: "alice", Username: "alice", Password: "pw"}}))
		listeners, stopService := startTestService(t, service)
		defer stopService()

		client, err := NewClient(ClientOptions{
			ServerAddress: M.SocksaddrFromNet(listeners[0].Addr()).Unwrap(),
			Username:      "alice",
			Password:      "pw",
			Multiplexing:  MultiplexingLow,
			HandshakeMode: HandshakeStandard,
		})
		require.NoError(t, err)
		defer client.Close()

		// Open UDP ASSOCIATE and send nothing; server must time out and close session.
		rawPacketConn, err := client.ListenPacket(t.Context(), M.Socksaddr{})
		require.NoError(t, err)
		defer rawPacketConn.Close()

		readErrCh := make(chan error, 1)
		go func() {
			var tmp [32]byte
			_, _, err := rawPacketConn.ReadFrom(tmp[:])
			readErrCh <- err
		}()

		select {
		case err := <-readErrCh:
			require.Error(t, err)
		case <-time.After(3 * time.Second):
			require.Fail(t, "server did not close UDP session after first-packet timeout")
		}
		require.False(t, handlerCalled.Load(), "handler must not be invoked if first UDP packet timed out")
	})
}

func TestIPUserCache(t *testing.T) {
	c := newIPUserCache()
	ip := netip.MustParseAddr("198.51.100.1").As16()

	require.Nil(t, c.lookup(ip))

	c.record(ip, "alice")
	c.record(ip, "bob")
	c.record(ip, "carol")
	snap := c.lookup(ip)
	require.Equal(t, []string{"carol", "bob", "alice"}, snap)

	// Re-recording the head user keeps order unchanged.
	c.record(ip, "carol")
	require.Equal(t, []string{"carol", "bob", "alice"}, c.lookup(ip))

	// Promoting an existing user moves it to the front without mutating earlier snapshots.
	c.record(ip, "bob")
	require.Equal(t, []string{"bob", "carol", "alice"}, c.lookup(ip))
	require.Equal(t, []string{"carol", "bob", "alice"}, snap)

	// Per-IP user list is capped at ipCacheMaxUsersPerIP, dropping the oldest entries.
	for i := range ipCacheMaxUsersPerIP + 4 {
		c.record(ip, fmt.Sprintf("u%02d", i))
	}
	got := c.lookup(ip)
	require.Len(t, got, ipCacheMaxUsersPerIP)
	require.Equal(t, fmt.Sprintf("u%02d", ipCacheMaxUsersPerIP+3), got[0])
	require.Equal(t, "u04", got[ipCacheMaxUsersPerIP-1])
}
