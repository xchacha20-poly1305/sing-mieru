package mieru

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestTrafficPatternBase64RoundTrip(t *testing.T) {
	original := &TrafficPattern{
		Seed:      new(int32(-42)),
		UnlockAll: new(true),
		TCPFragment: &TCPFragmentConfig{
			Enable:       new(true),
			MaxSleepMs:   new(int32(15)),
			Target:       new(TCPFragmentTargetFirstWrite),
			MinLen:       new(int32(8)),
			MaxLen:       new(int32(32)),
			MaxFragments: new(int32(3)),
		},
		Nonce: &NoncePatternConfig{
			Type:                new(NonceTypeFixed),
			ApplyToAllUDPPacket: new(true),
			MinLen:              new(int32(4)),
			MaxLen:              new(int32(8)),
			CustomHexStrings:    []string{"00010203", "deadbeef"},
		},
		Padding: &PaddingPatternConfig{
			MaxMiddlePaddingLen: new(int32(0)),
			MaxEndPaddingLen:    new(int32(128)),
		},
		LowEntropy: &LowEntropyPatternConfig{
			Mode:         new(LowEntropyMode48),
			MaskRotation: new(LowEntropyRotateLeft(7)),
		},
	}

	encoded, err := EncodeTrafficPatternBase64(original)
	require.NoError(t, err)
	decoded, err := ParseTrafficPatternBase64(encoded)
	require.NoError(t, err)
	require.Equal(t, original, decoded)

	// Verify explicit 0/false vs nil unset distinction survives wire round-trip.
	partial := &TrafficPattern{
		Padding: &PaddingPatternConfig{
			MaxMiddlePaddingLen: new(int32(0)),
		},
	}
	enc2, err := EncodeTrafficPatternBase64(partial)
	require.NoError(t, err)
	dec2, err := ParseTrafficPatternBase64(enc2)
	require.NoError(t, err)
	require.NotNil(t, dec2.Padding)
	require.NotNil(t, dec2.Padding.MaxMiddlePaddingLen)
	require.Equal(t, int32(0), *dec2.Padding.MaxMiddlePaddingLen)
	require.Nil(t, dec2.Padding.MaxEndPaddingLen)
}

func TestTrafficPatternImplicitGenerationDeterministic(t *testing.T) {
	cfg := &TrafficPattern{
		Seed:      new(int32(12345)),
		UnlockAll: new(true),
		TCPFragment: &TCPFragmentConfig{
			Enable: new(false), // explicit override must survive implicit gen
		},
	}
	eff1, err := ResolveTrafficPattern(cfg)
	require.NoError(t, err)
	eff2, err := ResolveTrafficPattern(cfg)
	require.NoError(t, err)
	require.Equal(t, eff1, eff2)
	require.False(t, eff1.TCPFragment.Enable, "explicit TCPFragment.Enable=false was overwritten")
	require.LessOrEqual(t, eff1.Nonce.MinLen, eff1.Nonce.MaxLen)
	require.LessOrEqual(t, eff1.TCPFragment.MinLen, eff1.TCPFragment.MaxLen)
}

func TestNoncePatternApply(t *testing.T) {
	// Printable ASCII
	p1 := &effectiveNoncePattern{Type: NonceTypePrintable, MinLen: 8, MaxLen: 8}
	var n1 [nonceSize]byte
	p1.apply(n1[:])
	for i := range 8 {
		require.GreaterOrEqual(t, n1[i], byte(0x20), "byte %d = 0x%02x not printable ASCII", i, n1[i])
		require.LessOrEqual(t, n1[i], byte(0x7e), "byte %d = 0x%02x not printable ASCII", i, n1[i])
	}

	// Printable subset
	p2 := &effectiveNoncePattern{Type: NonceTypePrintableSubset, MinLen: 10, MaxLen: 10}
	var n2 [nonceSize]byte
	for i := range n2 {
		n2[i] = byte(i * 11)
	}
	p2.apply(n2[:])
	for i := range 10 {
		require.True(t, strings.ContainsRune(common64Table, rune(n2[i])), "byte %d = 0x%02x not in COMMON64 table", i, n2[i])
	}

	// Fixed prefix
	p3 := &effectiveNoncePattern{Type: NonceTypeFixed, CustomPrefixes: [][]byte{{0x01, 0x02, 0x03, 0x04}}}
	var n3 [nonceSize]byte
	p3.apply(n3[:])
	require.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, n3[:4])
}

type recordWriteConn struct {
	net.Conn
	writes [][]byte
}

func (c *recordWriteConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

func TestTCPFragmentMaxFragments(t *testing.T) {
	f := &effectiveTCPFragment{
		Enable:       true,
		Target:       TCPFragmentTargetFirstWrite,
		MinLen:       8,
		MaxLen:       16,
		MaxFragments: 2,
	}
	payload := bytes.Repeat([]byte("A"), 100)
	conn := &recordWriteConn{}
	require.NoError(t, f.write(conn, payload, true, true))
	require.Len(t, conn.writes, 2)
	require.GreaterOrEqual(t, len(conn.writes[0]), 8)
	require.LessOrEqual(t, len(conn.writes[0]), 16)
	require.Equal(t, payload, bytes.Join(conn.writes, nil))
}

func TestHostnameOptionAndRandomDefault(t *testing.T) {
	// Empty hostname defaults to a random non-empty string.
	h1 := resolveHostname("")
	h2 := resolveHostname("")
	require.NotEmpty(t, h1)
	require.NotEmpty(t, h2)
	require.NotEqual(t, h1, h2)

	// Explicit hostname produces deterministic seed and padding bit.
	eff1, err := resolveTrafficPattern(&TrafficPattern{}, "node-alpha")
	require.NoError(t, err)
	eff2, err := resolveTrafficPattern(&TrafficPattern{}, "node-alpha")
	require.NoError(t, err)
	require.Equal(t, eff1, eff2)
	require.Equal(t, lowEntropyPaddingBit("node-alpha"), lowEntropyPaddingBit("node-alpha"))

	effOther, err := resolveTrafficPattern(&TrafficPattern{}, "node-beta")
	require.NoError(t, err)
	require.NotEqual(t, eff1.Seed, effOther.Seed)

	// Unspecified Seed with empty hostname uses a random default seed.
	randEff1, err := ResolveTrafficPattern(&TrafficPattern{})
	require.NoError(t, err)
	randEff2, err := ResolveTrafficPattern(&TrafficPattern{})
	require.NoError(t, err)
	require.NotEqual(t, randEff1.Seed, randEff2.Seed)

	// ClientOptions.Hostname and ServiceOptions.Hostname wire into pattern and padding bit.
	serverAddr := M.ParseSocksaddrHostPort("127.0.0.1", 8443)
	c1, err := NewClient(ClientOptions{
		ServerAddress:  serverAddr,
		Username:       "alice",
		Password:       "secret",
		Hostname:       "fixed-host",
		TrafficPattern: &TrafficPattern{},
	})
	require.NoError(t, err)
	c2, err := NewClient(ClientOptions{
		ServerAddress:  serverAddr,
		Username:       "alice",
		Password:       "secret",
		Hostname:       "fixed-host",
		TrafficPattern: &TrafficPattern{},
	})
	require.NoError(t, err)
	require.Equal(t, c1.pattern.Seed, c2.pattern.Seed)
	require.Equal(t, c1.lowEntropyPaddingBit, c2.lowEntropyPaddingBit)
	require.Equal(t, lowEntropyPaddingBit("fixed-host"), c1.lowEntropyPaddingBit)

	s1, err := NewService[string](ServiceOptions{
		Handler:        nopHandler{},
		Hostname:       "fixed-host",
		TrafficPattern: &TrafficPattern{},
	})
	require.NoError(t, err)
	require.Equal(t, c1.pattern.Seed, s1.pattern.Seed)
	require.Equal(t, c1.lowEntropyPaddingBit, s1.lowEntropyPaddingBit)
}

type nopHandler struct{}

func (nopHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func (nopHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}
