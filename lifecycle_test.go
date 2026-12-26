package mieru

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestUDPHandshakeCancellation(t *testing.T) {
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	client, err := NewClient(ClientOptions{ServerAddress: M.SocksaddrFromNet(listener.Addr()), Username: "alice", Password: "pw"})
	require.NoError(t, err)
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Cancel after the handshake reaches the wire and before any reply.
		var first [1]byte
		if _, err = io.ReadFull(conn, first[:]); err == nil {
			cancel()
		}
		_, _ = io.Copy(io.Discard, conn)
	}()
	_, err = client.ListenPacket(ctx, M.Socksaddr{})
	require.ErrorIs(t, err, context.Canceled)
}

// Pause one large transport write while leaving the handshake untouched.
type gatedConn struct {
	net.Conn
	remaining      int
	paused, resume chan struct{}
}

func (c *gatedConn) Write(p []byte) (int, error) {
	if len(p) > maxSessionPayloadLen && c.remaining > 0 {
		c.remaining--
		if c.remaining == 0 {
			close(c.paused)
			<-c.resume
		}
	}
	return c.Conn.Write(p)
}

type gatedDialer struct {
	N.Dialer
	paused, resume chan struct{}
}

func (d *gatedDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, dst)
	if err != nil {
		return nil, err
	}
	return &gatedConn{conn, 1, d.paused, d.resume}, nil
}

func TestCloseDrainsSessionWrites(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mux      MultiplexingLevel
		explicit bool
	}{
		{"no-idle", MultiplexingHigh, false},
		{"close-idle", MultiplexingHigh, true},
		{"no-mux", MultiplexingOff, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			received := make(chan []byte, 1)
			handler := &testRelayHandler{onTCP: func(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				received <- data
			}}
			_, client, cleanup := startTestServerAndClient(t, handler, nil, nil, HandshakeStandard, tc.mux)
			defer cleanup()
			dialer := &gatedDialer{client.dialer, make(chan struct{}), make(chan struct{})}
			client.dialer = dialer
			resume := sync.OnceFunc(func() {
				close(dialer.resume)
			})
			defer resume()
			if !tc.explicit && tc.mux != MultiplexingOff {
				client.SetKeepIdleConnections(false)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := client.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:9"))
			require.NoError(t, err)
			payload := bytes.Repeat([]byte("drain me"), 1<<17)
			n, err := conn.Write(payload)
			require.NoError(t, err)
			require.Equal(t, len(payload), n)
			select {
			case <-dialer.paused:
			case <-ctx.Done():
				t.Fatal("write did not reach transport")
			}
			require.NoError(t, conn.Close())
			if tc.explicit {
				client.CloseIdleConnections()
			}
			if tc.mux == MultiplexingOff {
				// Keep the writer blocked beyond the old 200 ms retirement timer.
				time.Sleep(300 * time.Millisecond)
			}
			resume()
			select {
			case got := <-received:
				require.Equal(t, len(payload), len(got))
				require.True(t, bytes.Equal(payload, got))
			case <-ctx.Done():
				t.Fatal("server did not receive EOF")
			}
			require.Eventually(t, func() bool {
				client.access.Lock()
				defer client.access.Unlock()
				return len(client.underlays) == 0
			}, time.Second, 10*time.Millisecond)
		})
	}
}

func TestUDPReadResumeAfterDeadline(t *testing.T) {
	addr := M.ParseSocksaddr("127.0.0.1:53")
	service, err := NewService[string](ServiceOptions{Handler: &testRelayHandler{t: t, onUDP: func(ctx context.Context, c N.PacketConn, src, dst M.Socksaddr, done N.CloseHandlerFunc) {
		defer c.Close()
		for {
			b := buf.NewSize(65535)
			a, err := c.ReadPacket(b)
			if err != nil {
				b.Release()
				return
			}
			if err = c.WritePacket(b, a); err != nil {
				return
			}
		}
	}}})
	require.NoError(t, err)
	defer service.Close()
	require.NoError(t, service.UpdateUsers([]User[string]{{User: "alice", Username: "alice", Password: "pw"}}))
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	paused, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() {
		close(resume)
	})
	defer unblock()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = service.NewConnection(t.Context(), &gatedConn{conn, 2, paused, resume}, M.Socksaddr{}, nil)
	}()
	client, err := NewClient(ClientOptions{ServerAddress: M.SocksaddrFromNet(listener.Addr()), Username: "alice", Password: "pw"})
	require.NoError(t, err)
	defer client.Close()
	packetConn, err := client.ListenPacket(t.Context(), addr)
	require.NoError(t, err)
	defer packetConn.Close()
	p := bytes.Repeat([]byte{42}, 50000)
	_, err = packetConn.WriteTo(p, addr.UDPAddr())
	require.NoError(t, err)
	select {
	case <-paused:
	case <-time.After(2 * time.Second):
		t.Fatal("no second segment")
	}
	require.NoError(t, packetConn.SetReadDeadline(time.Now().Add(150*time.Millisecond)))
	got := make([]byte, len(p))
	_, _, err = packetConn.ReadFrom(got)
	unblock()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, packetConn.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = packetConn.WriteTo([]byte("next"), addr.UDPAddr())
	require.NoError(t, err)
	n, _, err := packetConn.ReadFrom(got)
	require.NoError(t, err)
	require.Equal(t, len(p), n)
	require.True(t, bytes.Equal(p, got))
	n, _, err = packetConn.ReadFrom(got)
	require.NoError(t, err)
	require.Equal(t, "next", string(got[:n]))
}
