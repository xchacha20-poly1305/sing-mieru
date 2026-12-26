package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xchacha20-poly1305/sing-mieru"
	"google.golang.org/protobuf/proto"
)

const bigEcho = 160*1024 + 13

type countingConn struct {
	net.Conn
	inBytes  *atomic.Int64
	outBytes *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.inBytes.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.outBytes.Add(int64(n))
	}
	return n, err
}

type countingSingDialer struct {
	inBytes  atomic.Int64
	outBytes atomic.Int64
	dials    atomic.Int64
}

func (d *countingSingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	d.dials.Add(1)
	return &countingConn{Conn: conn, inBytes: &d.inBytes, outBytes: &d.outBytes}, nil
}

func (d *countingSingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

type countingUpstreamDialer struct {
	base     net.Dialer
	inBytes  atomic.Int64
	outBytes atomic.Int64
	dials    atomic.Int64
}

func (d *countingUpstreamDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.base.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	d.dials.Add(1)
	return &countingConn{Conn: conn, inBytes: &d.inBytes, outBytes: &d.outBytes}, nil
}

func pickAdjacentPortRange(t testing.TB) (uint16, string) {
	t.Helper()
	for range 64 {
		p := uint16(15000 + mrand.IntN(14000))
		first, err := net.Listen(N.NetworkTCP, fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		second, err := net.Listen(N.NetworkTCP, fmt.Sprintf("127.0.0.1:%d", p+1))
		_ = first.Close()
		if err == nil {
			_ = second.Close()
			return p, fmt.Sprintf("%d-%d", p, p+1)
		}
	}
	require.Fail(t, "failed to find two adjacent free loopback ports")
	return 0, ""
}

func startTCPEchoServer(t testing.TB) M.Socksaddr {
	t.Helper()
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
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
	return M.SocksaddrFromNet(listener.Addr()).Unwrap()
}

func startUDPEchoServer(t testing.TB) M.Socksaddr {
	t.Helper()
	packetConn, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = packetConn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := packetConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = packetConn.WriteTo(buf[:n], addr)
		}
	}()
	return M.SocksaddrFromNet(packetConn.LocalAddr()).Unwrap()
}

func echoTCP(c net.Conn, size int) error {
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	data := make([]byte, size)
	_, _ = rand.Read(data)
	if n, err := c.Write(data); err != nil || n != size {
		return E.Cause(err, "write ", n, "/", size)
	}
	got := make([]byte, size)
	if n, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, data) {
		return E.Cause(err, "echo ", n, "/", size)
	}
	return nil
}

func echoUDPSizes(t *testing.T, pc net.PacketConn, dst M.Socksaddr) {
	t.Helper()
	for _, size := range []int{0, 17, 1301, 0, 39} {
		require.NoError(t, pc.SetDeadline(time.Now().Add(5*time.Second)))
		data := make([]byte, size)
		_, _ = rand.Read(data)
		n, err := pc.WriteTo(data, dst.UDPAddr())
		require.NoError(t, err)
		require.Equal(t, size, n)

		var reply [2048]byte
		n, addr, err := pc.ReadFrom(reply[:])
		require.NoError(t, err)
		require.Equal(t, size, n)
		require.Equal(t, data, reply[:n])
		require.Equal(t, dst, M.SocksaddrFromNet(addr).Unwrap())
	}
}

func checkRejected(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	var one [1]byte
	n, err := c.Read(one[:])
	require.Zero(t, n)
	require.Error(t, err)
	require.False(t, os.IsTimeout(err), "expected rejection without timeout, got %v", err)
}

func buildPatternPair(
	mode mieru.LowEntropyMode,
	rot mieru.LowEntropyMaskRotation,
	nonce mieru.NonceType,
) (*mieru.TrafficPattern, *appctlpb.TrafficPattern) {
	singPat := &mieru.TrafficPattern{
		Seed:      new(int32(123)),
		UnlockAll: new(true),
		TCPFragment: &mieru.TCPFragmentConfig{
			Enable:       new(true),
			MaxSleepMs:   new(int32(1)),
			Target:       new(mieru.TCPFragmentTargetFirstWrite),
			MinLen:       new(int32(8)),
			MaxLen:       new(int32(32)),
			MaxFragments: new(int32(3)),
		},
		Nonce: &mieru.NoncePatternConfig{
			Type:             &nonce,
			MinLen:           new(int32(4)),
			MaxLen:           new(int32(8)),
			CustomHexStrings: []string{"deadbeef"},
		},
		Padding: &mieru.PaddingPatternConfig{
			MaxMiddlePaddingLen: new(int32(23)),
			MaxEndPaddingLen:    new(int32(37)),
		},
		LowEntropy: &mieru.LowEntropyPatternConfig{
			Mode:         &mode,
			MaskRotation: &rot,
		},
	}
	upPat := &appctlpb.TrafficPattern{
		Seed:      new(int32(123)),
		UnlockAll: new(true),
		TcpFragment: &appctlpb.TCPFragment{
			Enable:       new(true),
			MaxSleepMs:   new(int32(1)),
			Target:       appctlpb.TCPFragmentTarget_TCP_FRAGMENT_TARGET_FIRST_WRITE.Enum(),
			MinLen:       new(int32(8)),
			MaxLen:       new(int32(32)),
			MaxFragments: new(int32(3)),
		},
		Nonce: &appctlpb.NoncePattern{
			Type:             appctlpb.NonceType(nonce).Enum(),
			MinLen:           new(int32(4)),
			MaxLen:           new(int32(8)),
			CustomHexStrings: []string{"deadbeef"},
		},
		Padding: &appctlpb.PaddingPattern{
			MaxMiddlePaddingLen: new(int32(23)),
			MaxEndPaddingLen:    new(int32(37)),
		},
		LowEntropy: &appctlpb.LowEntropyPattern{
			Mode:         appctlpb.LowEntropyMode(mode).Enum(),
			MaskRotation: appctlpb.LowEntropyMaskRotation(rot).Enum(),
		},
	}
	return singPat, upPat
}

type singRelayHandler struct {
	authedUsers sync.Map
}

func (h *singRelayHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if user, loaded := auth.UserFromContext[string](ctx); loaded {
		h.authedUsers.Store(user, true)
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

func (h *singRelayHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	if user, loaded := auth.UserFromContext[string](ctx); loaded {
		h.authedUsers.Store(user, true)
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

func startUpstreamServer(t testing.TB, ports, password string, pat *appctlpb.TrafficPattern) *sync.Map {
	t.Helper()
	server := mieruserver.NewServer()
	cfg := &appctlpb.ServerConfig{
		ListenIPAddress: new("127.0.0.1"),
		PortBindings: []*appctlpb.PortBinding{
			{
				PortRange: new(ports),
				Protocol:  appctlpb.TransportProtocol_TCP.Enum(),
			},
		},
		Users: []*appctlpb.User{
			{
				Name:            new("alice"),
				Password:        new(password),
				AllowLoopbackIP: new(true),
			},
		},
		TrafficPattern: pat,
	}
	require.NoError(t, server.Store(&mieruserver.ServerConfig{Config: cfg}))
	require.NoError(t, server.Start())
	var authedUsers sync.Map
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = server.Stop()
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, req, err := server.Accept()
			if err != nil {
				return
			}
			if userContext, isUserContext := conn.(apicommon.UserContext); isUserContext {
				authedUsers.Store(userContext.UserName(), true)
			}
			go handleUpstreamAccepted(conn, req)
		}
	}()
	return &authedUsers
}

func handleUpstreamAccepted(conn net.Conn, req *model.Request) {
	defer conn.Close()
	zeroBind := model.AddrSpec{IP: net.IPv4zero, Port: 0}
	switch req.Command {
	case constant.Socks5ConnectCmd:
		out, err := net.DialTimeout(N.NetworkTCP, req.DstAddr.String(), 5*time.Second)
		if err != nil {
			_ = model.WriteSocks5Response(conn, constant.Socks5ReplyHostUnreachable, zeroBind)
			return
		}
		defer out.Close()
		if err := model.WriteSocks5Response(conn, constant.Socks5ReplySuccess, zeroBind); err != nil {
			return
		}
		var waitGroup sync.WaitGroup
		waitGroup.Go(func() {
			_, _ = io.Copy(out, conn)
			if tcpConn, isTCPConn := out.(*net.TCPConn); isTCPConn {
				_ = tcpConn.CloseWrite()
			}
		})
		_, _ = io.Copy(conn, out)
		_ = conn.Close()
		waitGroup.Wait()

	case constant.Socks5UDPAssociateCmd:
		udpOut, err := net.ListenPacket(N.NetworkUDP, "127.0.0.1:0")
		if err != nil {
			_ = model.WriteSocks5Response(conn, constant.Socks5ReplyServerFailure, zeroBind)
			return
		}
		defer udpOut.Close()
		if err := model.WriteSocks5Response(conn, constant.Socks5ReplySuccess, zeroBind); err != nil {
			return
		}
		tunnel := apicommon.NewUDPAssociateWrapper(apicommon.NewPacketOverStreamTunnel(conn))
		var waitGroup sync.WaitGroup
		waitGroup.Go(func() {
			buffer := make([]byte, 65535)
			for {
				n, addr, err := udpOut.ReadFrom(buffer)
				if err != nil {
					_ = tunnel.Close()
					return
				}
				if _, err := tunnel.WriteTo(buffer[:n], addr); err != nil {
					return
				}
			}
		})
		buffer := make([]byte, 65535)
		for {
			n, addr, err := tunnel.ReadFrom(buffer)
			if err != nil {
				break
			}
			if _, err := udpOut.WriteTo(buffer[:n], addr); err != nil {
				break
			}
		}
		_ = udpOut.Close()
		waitGroup.Wait()

	default:
		_ = model.WriteSocks5Response(conn, constant.Socks5ReplyCommandNotSupported, zeroBind)
	}
}

func startUpstreamClient(
	t testing.TB,
	ports, username, password string,
	pat *appctlpb.TrafficPattern,
	handshakeMode appctlpb.HandshakeMode,
	mux appctlpb.MultiplexingLevel,
	dialer apicommon.Dialer,
) mieruclient.Client {
	t.Helper()
	client := mieruclient.NewClient()
	profile := &appctlpb.ClientProfile{
		ProfileName: new("e2e"),
		User: &appctlpb.User{
			Name:     new(username),
			Password: new(password),
		},
		Servers: []*appctlpb.ServerEndpoint{
			{
				IpAddress: new("127.0.0.1"),
				PortBindings: []*appctlpb.PortBinding{
					{
						PortRange: new(ports),
						Protocol:  appctlpb.TransportProtocol_TCP.Enum(),
					},
				},
			},
		},
		HandshakeMode: handshakeMode.Enum(),
		Multiplexing: &appctlpb.MultiplexingConfig{
			Level: mux.Enum(),
		},
		TrafficPattern: pat,
	}
	require.NoError(t, client.Store(&mieruclient.ClientConfig{
		Profile: profile,
		Dialer:  dialer,
	}))
	require.NoError(t, client.Start())
	t.Cleanup(func() { _ = client.Stop() })
	return client
}

func TestTrafficPatternInterop(t *testing.T) {
	original := &mieru.TrafficPattern{
		Seed:      new(int32(-42)),
		UnlockAll: new(true),
		TCPFragment: &mieru.TCPFragmentConfig{
			Enable:       new(true),
			MaxSleepMs:   new(int32(15)),
			Target:       new(mieru.TCPFragmentTargetFirstWrite),
			MinLen:       new(int32(8)),
			MaxLen:       new(int32(32)),
			MaxFragments: new(int32(3)),
		},
		Nonce: &mieru.NoncePatternConfig{
			Type:                new(mieru.NonceTypeFixed),
			ApplyToAllUDPPacket: new(true),
			MinLen:              new(int32(4)),
			MaxLen:              new(int32(8)),
			CustomHexStrings:    []string{"00010203", "deadbeef"},
		},
		Padding: &mieru.PaddingPatternConfig{
			MaxMiddlePaddingLen: new(int32(0)),
			MaxEndPaddingLen:    new(int32(128)),
		},
		LowEntropy: &mieru.LowEntropyPatternConfig{
			Mode:         new(mieru.LowEntropyMode48),
			MaskRotation: new(mieru.LowEntropyRotateLeft(7)),
		},
	}

	encoded, err := mieru.EncodeTrafficPatternBase64(original)
	require.NoError(t, err)
	decodedUp, err := trafficpattern.Decode(encoded)
	require.NoError(t, err)
	require.NoError(t, trafficpattern.Validate(decodedUp))

	wantUp := &appctlpb.TrafficPattern{
		Seed:      new(int32(-42)),
		UnlockAll: new(true),
		TcpFragment: &appctlpb.TCPFragment{
			Enable:       new(true),
			MaxSleepMs:   new(int32(15)),
			Target:       appctlpb.TCPFragmentTarget_TCP_FRAGMENT_TARGET_FIRST_WRITE.Enum(),
			MinLen:       new(int32(8)),
			MaxLen:       new(int32(32)),
			MaxFragments: new(int32(3)),
		},
		Nonce: &appctlpb.NoncePattern{
			Type:                appctlpb.NonceType_NONCE_TYPE_FIXED.Enum(),
			ApplyToAllUDPPacket: new(true),
			MinLen:              new(int32(4)),
			MaxLen:              new(int32(8)),
			CustomHexStrings:    []string{"00010203", "deadbeef"},
		},
		Padding: &appctlpb.PaddingPattern{
			MaxMiddlePaddingLen: new(int32(0)),
			MaxEndPaddingLen:    new(int32(128)),
		},
		LowEntropy: &appctlpb.LowEntropyPattern{
			Mode:         appctlpb.LowEntropyMode_LOW_ENTROPY_MODE_48.Enum(),
			MaskRotation: appctlpb.LowEntropyMaskRotation_LOW_ENTROPY_MASK_ROTATE_LEFT_7.Enum(),
		},
	}
	require.True(t, proto.Equal(wantUp, decodedUp), "upstream decoded mismatch:\ngot:  %v\nwant: %v", decodedUp, wantUp)

	// Reverse direction: upstream Encode -> sing-mieru ParseTrafficPatternBase64.
	upEncoded := trafficpattern.Encode(wantUp)
	decodedSing, err := mieru.ParseTrafficPatternBase64(upEncoded)
	require.NoError(t, err)
	require.Equal(t, original, decodedSing)

	// Verify deterministic implicit traffic pattern resolution matches upstream.
	for _, seed := range []int32{-42, 0, 12345, 999999} {
		for _, unlockAll := range []bool{false, true} {
			singEff, err := mieru.ResolveTrafficPattern(&mieru.TrafficPattern{
				Seed:      new(seed),
				UnlockAll: new(unlockAll),
			})
			require.NoError(t, err, "seed=%d unlockAll=%v", seed, unlockAll)

			upCfg, err := trafficpattern.NewConfig(&appctlpb.TrafficPattern{
				Seed:      new(seed),
				UnlockAll: new(unlockAll),
			})
			require.NoError(t, err, "seed=%d unlockAll=%v", seed, unlockAll)

			upEff := upCfg.Effective()
			require.Equal(t, upEff.GetTcpFragment().GetEnable(), singEff.TCPFragment.Enable, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int(upEff.GetTcpFragment().GetMaxSleepMs()), singEff.TCPFragment.MaxSleepMs, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int32(upEff.GetTcpFragment().GetTarget()), int32(singEff.TCPFragment.Target), "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int(upEff.GetTcpFragment().GetMinLen()), singEff.TCPFragment.MinLen, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int(upEff.GetTcpFragment().GetMaxLen()), singEff.TCPFragment.MaxLen, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int(upEff.GetTcpFragment().GetMaxFragments()), singEff.TCPFragment.MaxFragments, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int32(upEff.GetNonce().GetType()), int32(singEff.Nonce.Type), "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, upEff.GetNonce().GetApplyToAllUDPPacket(), singEff.Nonce.ApplyToAllUDPPacket, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int(upEff.GetNonce().GetMinLen()), singEff.Nonce.MinLen, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int(upEff.GetNonce().GetMaxLen()), singEff.Nonce.MaxLen, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int(upEff.GetPadding().GetMaxMiddlePaddingLen()), singEff.Padding.MaxMiddlePaddingLen, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int(upEff.GetPadding().GetMaxEndPaddingLen()), singEff.Padding.MaxEndPaddingLen, "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int32(upEff.GetLowEntropy().GetMode()), int32(singEff.LowEntropy.Mode), "seed=%d unlockAll=%v", seed, unlockAll)
			require.Equal(t, int32(upEff.GetLowEntropy().GetMaskRotation()), int32(singEff.LowEntropy.MaskRotation), "seed=%d unlockAll=%v", seed, unlockAll)
		}
	}
}

func runSingClientToUpstreamServer(t *testing.T, singPat *mieru.TrafficPattern, upPat *appctlpb.TrafficPattern) {
	startPort, upPorts := pickAdjacentPortRange(t)
	singPorts := fmt.Sprintf("%d:%d", startPort, startPort+1)
	password := rand.Text()
	authedUsers := startUpstreamServer(t, upPorts, password, upPat)
	tcpDst := startTCPEchoServer(t)
	udpDst := startUDPEchoServer(t)

	for _, handshakeMode := range []mieru.HandshakeMode{mieru.HandshakeStandard, mieru.HandshakeNoWait} {
		dialer := &countingSingDialer{}
		client, err := mieru.NewClient(mieru.ClientOptions{
			Dialer:         dialer,
			Username:       "alice",
			Password:       password,
			ServerAddress:  M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
			ServerPorts:    []string{singPorts},
			HandshakeMode:  handshakeMode,
			Multiplexing:   mieru.MultiplexingHigh,
			TrafficPattern: singPat,
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		conn, err := client.DialContext(ctx, N.NetworkTCP, tcpDst)
		cancel()
		require.NoError(t, err, "hs=%d dial tcp", handshakeMode)
		for _, size := range []int{31, bigEcho} {
			err := echoTCP(conn, size)
			if err != nil {
				_ = conn.Close()
				require.NoError(t, err, "hs=%d", handshakeMode)
			}
		}
		_ = conn.Close()

		_, loaded := authedUsers.Load("alice")
		require.True(t, loaded, "hs=%d upstream server missing authenticated user alice", handshakeMode)

		if singPat != nil {
			minWire := int64(bigEcho * 8 / (3 + int(*singPat.LowEntropy.Mode)))
			require.GreaterOrEqual(t, dialer.inBytes.Load(), minWire, "hs=%d expected reverse low entropy wire expansion", handshakeMode)
		} else {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			packetConn, err := client.ListenPacket(ctx, udpDst)
			cancel()
			require.NoError(t, err, "hs=%d listen packet", handshakeMode)
			echoUDPSizes(t, packetConn, udpDst)
			_ = packetConn.Close()
		}
	}

	if singPat != nil {
		return
	}

	for _, mux := range []mieru.MultiplexingLevel{mieru.MultiplexingOff, mieru.MultiplexingMiddle, mieru.MultiplexingHigh} {
		dialer := &countingSingDialer{}
		client, err := mieru.NewClient(mieru.ClientOptions{
			Dialer:        dialer,
			Username:      "alice",
			Password:      password,
			ServerAddress: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
			ServerPorts:   []string{singPorts},
			HandshakeMode: mieru.HandshakeStandard,
			Multiplexing:  mux,
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = client.Close()
		})

		const count = 12
		conns := make([]net.Conn, count)
		for i := range conns {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			conn, err := client.DialContext(ctx, "tcp", tcpDst)
			cancel()
			require.NoError(t, err, "mux=%d dial %d", mux, i)
			conns[i] = conn
			t.Cleanup(func() {
				_ = conn.Close()
			})
		}
		dials := dialer.dials.Load()
		t.Logf("sing->upstream mux=%d sessions=%d transports=%d", mux, count, dials)
		require.Equal(t, mux == mieru.MultiplexingOff, dials == count, "unexpected transport count %d for mux=%d", dials, mux)
		var waitGroup sync.WaitGroup
		for _, conn := range conns {
			waitGroup.Go(func() {
				assert.NoError(t, echoTCP(conn, bigEcho), "mux=%d", mux)
			})
		}
		waitGroup.Wait()
	}
}

func startSingServer(t testing.TB, startPort uint16, users []mieru.User[string], singPat *mieru.TrafficPattern) (*singRelayHandler, []net.Listener) {
	t.Helper()
	handler := &singRelayHandler{}
	service, err := mieru.NewService[string](mieru.ServiceOptions{
		Handler:        handler,
		TrafficPattern: singPat,
	})
	require.NoError(t, err)
	require.NoError(t, service.UpdateUsers(users))

	var listeners []net.Listener
	for _, port := range []uint16{startPort, startPort + 1} {
		listener, err := net.Listen(N.NetworkTCP, fmt.Sprintf("127.0.0.1:%d", port))
		require.NoError(t, err)
		listeners = append(listeners, listener)
	}
	var acceptWG sync.WaitGroup
	for _, listener := range listeners {
		acceptWG.Go(func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				acceptWG.Go(func() {
					source := M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap()
					_ = service.NewConnection(t.Context(), conn, source, nil)
				})
			}
		})
	}
	t.Cleanup(func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		_ = service.Close()
		acceptWG.Wait()
	})

	return handler, listeners
}

func runUpstreamClientToSingServer(t *testing.T, singPat *mieru.TrafficPattern, upPat *appctlpb.TrafficPattern) {
	startPort, ports := pickAdjacentPortRange(t)
	users := []mieru.User[string]{
		{User: "alice", Username: "alice", Password: "alice-password"},
		{User: "bob", Username: "bob", Password: "bob-password"},
	}
	handler, listeners := startSingServer(t, startPort, users, singPat)
	tcpDst := startTCPEchoServer(t)
	udpDst := startUDPEchoServer(t)

	for _, handshakeMode := range []appctlpb.HandshakeMode{appctlpb.HandshakeMode_HANDSHAKE_STANDARD, appctlpb.HandshakeMode_HANDSHAKE_NO_WAIT} {
		dialer := &countingUpstreamDialer{}
		upstreamClient := startUpstreamClient(t, ports, users[1].Username, users[1].Password, upPat, handshakeMode, appctlpb.MultiplexingLevel_MULTIPLEXING_HIGH, dialer)

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		conn, err := upstreamClient.DialContext(ctx, tcpDst.TCPAddr())
		cancel()
		require.NoError(t, err, "hs=%v dial tcp", handshakeMode)
		t.Cleanup(func() {
			_ = conn.Close()
		})

		for _, size := range []int{31, bigEcho} {
			require.NoError(t, echoTCP(conn, size), "hs=%v", handshakeMode)
		}
		_, loaded := handler.authedUsers.Load("bob")
		require.True(t, loaded, "hs=%v sing server missing authenticated user bob", handshakeMode)

		if singPat != nil {
			minWire := int64(bigEcho * 8 / (3 + int(*singPat.LowEntropy.Mode)))
			require.GreaterOrEqual(t, dialer.outBytes.Load(), minWire, "hs=%v expected outgoing low entropy wire expansion", handshakeMode)
			require.GreaterOrEqual(t, dialer.inBytes.Load(), minWire, "hs=%v expected incoming low entropy wire expansion", handshakeMode)
			_ = conn.Close()
			continue
		}

		// UDP Associate over stream from upstream client -> sing-mieru server.
		ctx, cancel = context.WithTimeout(t.Context(), 10*time.Second)
		uStream, err := upstreamClient.DialContext(ctx, udpDst.UDPAddr())
		cancel()
		require.NoError(t, err, "hs=%v dial udp", handshakeMode)
		packetConn := apicommon.NewUDPAssociateWrapper(apicommon.NewPacketOverStreamTunnel(uStream))
		echoUDPSizes(t, packetConn, udpDst)
		_ = packetConn.Close()

		if handshakeMode == appctlpb.HandshakeMode_HANDSHAKE_STANDARD {
			// Exercise active-probe rejection, wrong-password rejection, and second user
			// while the valid sibling connection stays alive.
			for _, listener := range listeners {
				probe, err := net.DialTimeout(N.NetworkTCP, listener.Addr().String(), time.Second)
				require.NoError(t, err)
				_ = probe.SetDeadline(time.Now().Add(5 * time.Second))
				garbage := make([]byte, 256)
				_, _ = rand.Read(garbage)
				_, err = probe.Write(garbage)
				if err != nil {
					_ = probe.Close()
					require.NoError(t, err)
				}
				_ = probe.(*net.TCPConn).CloseWrite()
				checkRejected(t, probe)
			}

			badClient := startUpstreamClient(t, ports, "alice", "wrong-password", nil, appctlpb.HandshakeMode_HANDSHAKE_NO_WAIT, appctlpb.MultiplexingLevel_MULTIPLEXING_OFF, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			wrong, err := badClient.DialContext(ctx, tcpDst.TCPAddr())
			cancel()
			require.NoError(t, err, "dial wrong password no-wait")
			_ = wrong.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := wrong.Write(make([]byte, 65536)); err != nil && !errors.Is(err, io.EOF) {
				// Server may already have closed the connection mid-write.
				t.Logf("wrong password write returned expected error: %v", err)
			}
			checkRejected(t, wrong)
			_, loaded := handler.authedUsers.Load("alice")
			require.False(t, loaded, "wrong password reached handler")

			aliceClient := startUpstreamClient(t, ports, users[0].Username, users[0].Password, nil, appctlpb.HandshakeMode_HANDSHAKE_STANDARD, appctlpb.MultiplexingLevel_MULTIPLEXING_LOW, nil)
			ctx, cancel = context.WithTimeout(t.Context(), 10*time.Second)
			other, err := aliceClient.DialContext(ctx, tcpDst.TCPAddr())
			cancel()
			require.NoError(t, err, "alice dial")
			if err := echoTCP(other, 1234); err != nil {
				_ = other.Close()
				require.NoError(t, err, "alice echo")
			}
			_ = other.Close()
			_, loaded = handler.authedUsers.Load("alice")
			require.True(t, loaded, "missing second user alice")

			// Verify original sibling connection is still healthy.
			require.NoError(t, echoTCP(conn, 4097), "valid sibling echo")
		}
		_ = conn.Close()
	}

	if singPat != nil {
		return
	}

	for _, mux := range []appctlpb.MultiplexingLevel{
		appctlpb.MultiplexingLevel_MULTIPLEXING_OFF,
		appctlpb.MultiplexingLevel_MULTIPLEXING_MIDDLE,
		appctlpb.MultiplexingLevel_MULTIPLEXING_HIGH,
	} {
		dialer := &countingUpstreamDialer{}
		upstreamClient := startUpstreamClient(t, ports, users[0].Username, users[0].Password, nil, appctlpb.HandshakeMode_HANDSHAKE_STANDARD, mux, dialer)

		const count = 12
		conns := make([]net.Conn, count)
		for i := range conns {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			conn, err := upstreamClient.DialContext(ctx, tcpDst.TCPAddr())
			cancel()
			require.NoError(t, err, "mux=%v dial %d", mux, i)
			conns[i] = conn
			t.Cleanup(func() {
				_ = conn.Close()
			})
		}
		dials := dialer.dials.Load()
		t.Logf("upstream->sing mux=%v sessions=%d transports=%d", mux, count, dials)
		require.Equal(t, mux == appctlpb.MultiplexingLevel_MULTIPLEXING_OFF, dials == count, "unexpected transport count %d for mux=%v", dials, mux)
		var waitGroup sync.WaitGroup
		for _, conn := range conns {
			waitGroup.Go(func() {
				assert.NoError(t, echoTCP(conn, bigEcho), "mux=%v", mux)
			})
		}
		waitGroup.Wait()
	}
}

func TestE2EInterop(t *testing.T) {
	directions := []struct {
		name string
		run  func(*testing.T, *mieru.TrafficPattern, *appctlpb.TrafficPattern)
	}{
		{name: "sing-client-to-upstream-server", run: runSingClientToUpstreamServer},
		{name: "upstream-client-to-sing-server", run: runUpstreamClientToSingServer},
	}
	for _, dir := range directions {
		t.Run(dir.name, func(t *testing.T) {
			t.Run("default", func(t *testing.T) {
				dir.run(t, nil, nil)
			})
			for mode := mieru.LowEntropyMode32; mode <= mieru.LowEntropyMode56; mode++ {
				rotations := []mieru.LowEntropyMaskRotation{
					0,
					mieru.LowEntropyRotateRight(3),
					mieru.LowEntropyRotateLeft(7),
				}
				for i, rot := range rotations {
					t.Run(fmt.Sprintf("le%d-rot%d", 24+8*mode, rot), func(t *testing.T) {
						singPat, upPat := buildPatternPair(mode, rot, mieru.NonceType(i+1))
						dir.run(t, singPat, upPat)
					})
				}
			}
		})
	}
}
