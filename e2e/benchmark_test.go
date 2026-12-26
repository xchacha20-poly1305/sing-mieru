package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/stretchr/testify/require"
	"github.com/xchacha20-poly1305/sing-mieru"
)

func BenchmarkE2E(b *testing.B) {
	implementations := []string{"sing", "upstream"}
	for _, workload := range []struct {
		name string
		size int
		udp  bool
	}{
		{"TCP64", 64, false},
		{"TCP256KiB", 256 << 10, false},
		{"UDP1200", 1200, true},
	} {
		for _, server := range implementations {
			for _, client := range implementations {
				b.Run(workload.name+"/server="+server+"/client="+client, func(b *testing.B) {
					echo := startBenchmarkEcho(b, client, server, workload.udp)
					payload := make([]byte, workload.size)
					_, _ = rand.Read(payload)
					reply := make([]byte, workload.size+1)
					require.NoError(b, echo(payload, reply))
					b.ReportAllocs()
					b.SetBytes(int64(len(payload)))
					var sequence uint64
					for b.Loop() {
						sequence++
						binary.BigEndian.PutUint64(payload, sequence)
						if err := echo(payload, reply); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}

func startBenchmarkEcho(b *testing.B, client, server string, udp bool) func([]byte, []byte) error {
	b.Helper()
	port, ports := pickAdjacentPortRange(b)
	password := rand.Text()
	if server == "sing" {
		startSingServer(b, port, []mieru.User[string]{{User: "alice", Username: "alice", Password: password}}, nil)
	} else {
		startUpstreamServer(b, ports, password, nil)
	}
	var dst M.Socksaddr
	if udp {
		dst = startUDPEchoServer(b)
	} else {
		dst = startTCPEchoServer(b)
	}

	ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
	defer cancel()
	var stream net.Conn
	var packet net.PacketConn
	var err error
	if client == "sing" {
		upstreamClient, err := mieru.NewClient(mieru.ClientOptions{
			Username: "alice", Password: password,
			ServerAddress: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
			ServerPorts:   []string{fmt.Sprintf("%d:%d", port, port+1)},
			HandshakeMode: mieru.HandshakeStandard,
			Multiplexing:  mieru.MultiplexingHigh,
		})
		require.NoError(b, err)
		b.Cleanup(func() {
			_ = upstreamClient.Close()
		})
		if udp {
			packet, err = upstreamClient.ListenPacket(ctx, dst)
		} else {
			stream, err = upstreamClient.DialContext(ctx, N.NetworkTCP, dst)
		}
		require.NoError(b, err)
	} else {
		upstreamClient := startUpstreamClient(b, ports, "alice", password, nil,
			appctlpb.HandshakeMode_HANDSHAKE_STANDARD, appctlpb.MultiplexingLevel_MULTIPLEXING_HIGH, &net.Dialer{})
		if udp {
			stream, err = upstreamClient.DialContext(ctx, dst.UDPAddr())
			require.NoError(b, err)
			packet = apicommon.NewUDPAssociateWrapper(apicommon.NewPacketOverStreamTunnel(stream))
		} else {
			stream, err = upstreamClient.DialContext(ctx, dst.TCPAddr())
			require.NoError(b, err)
		}
	}

	if udp {
		b.Cleanup(func() {
			_ = packet.Close()
		})
		addr := dst.UDPAddr()
		return func(payload, reply []byte) error {
			if err := packet.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return err
			}
			if n, err := packet.WriteTo(payload, addr); err != nil {
				return err
			} else if n != len(payload) {
				return io.ErrShortWrite
			}
			n, from, err := packet.ReadFrom(reply)
			if err != nil {
				return err
			}
			if M.SocksaddrFromNet(from).Unwrap() != dst || !bytes.Equal(payload, reply[:n]) {
				return fmt.Errorf("unexpected UDP echo from %v (%d bytes)", from, n)
			}
			return nil
		}
	}
	b.Cleanup(func() {
		_ = stream.Close()
	})
	return func(payload, reply []byte) error {
		if err := stream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		if n, err := stream.Write(payload); err != nil {
			return err
		} else if n != len(payload) {
			return io.ErrShortWrite
		}
		if _, err := io.ReadFull(stream, reply[:len(payload)]); err != nil {
			return err
		}
		if !bytes.Equal(payload, reply[:len(payload)]) {
			return fmt.Errorf("TCP echo mismatch")
		}
		return nil
	}
}
