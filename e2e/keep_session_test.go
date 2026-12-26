package e2e_test

import (
	"context"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"github.com/xchacha20-poly1305/sing-mieru"
)

func TestKeepSession(t *testing.T) {
	port, ports := pickAdjacentPortRange(t)
	password := rand.Text()
	startUpstreamServer(t, ports, password, nil)
	destination := startTCPEchoServer(t)
	for _, test := range []struct {
		name      string
		mux       mieru.MultiplexingLevel
		clear     func(*mieru.Client)
		wantDials int64
	}{
		{"reuse once", mieru.MultiplexingLow, nil, 1},
		{"multiplexing off", mieru.MultiplexingOff, nil, 2},
		{"explicit cleanup", mieru.MultiplexingHigh, (*mieru.Client).CloseIdleConnections, 2},
		{"network change", mieru.MultiplexingHigh, (*mieru.Client).Reset, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			dialer := &countingSingDialer{}
			client, err := mieru.NewClient(mieru.ClientOptions{
				Dialer:        dialer,
				Username:      "alice",
				Password:      password,
				ServerAddress: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), port),
				HandshakeMode: mieru.HandshakeNoWait,
				Multiplexing:  test.mux,
			})
			require.NoError(t, err)
			defer client.Close()
			client.SetKeepIdleConnections(false)
			request := func(ctx context.Context) {
				t.Helper()
				conn, err := client.DialContext(ctx, N.NetworkTCP, destination)
				require.NoError(t, err)
				defer conn.Close()
				require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
				require.NoError(t, echoTCP(conn, 64))
			}
			for range 8 {
				before := dialer.dials.Load()
				request(mieru.ContextWithKeepSession(t.Context()))
				if test.clear != nil {
					test.clear(client)
				}
				request(t.Context())
				require.Equal(t, before+test.wantDials, dialer.dials.Load())
				request(t.Context())
				require.Equal(t, before+test.wantDials+1, dialer.dials.Load())
			}
		})
	}
}
