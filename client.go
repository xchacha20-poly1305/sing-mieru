package mieru

import (
	"context"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

type keepSessionKey struct{}

func ContextWithKeepSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, (*keepSessionKey)(nil), true)
}

func keepSessionFromContext(ctx context.Context) bool {
	keep, _ := ctx.Value((*keepSessionKey)(nil)).(bool)
	return keep
}

// MultiplexingLevel controls how aggressively sessions share TCP underlays.
type MultiplexingLevel int

const (
	MultiplexingDefault MultiplexingLevel = iota
	MultiplexingOff
	MultiplexingLow
	MultiplexingMiddle
	MultiplexingHigh
)

func (m MultiplexingLevel) factor() int {
	switch m {
	case MultiplexingOff:
		return 0
	case MultiplexingMiddle:
		return 2
	case MultiplexingHigh:
		return 3
	default: // MultiplexingDefault, MultiplexingLow
		return 1
	}
}

// HandshakeMode selects between 1-RTT standard and 0-RTT pipelined SOCKS5
// handshakes inside mieru sessions.
type HandshakeMode int

const (
	HandshakeStandard HandshakeMode = iota
	HandshakeNoWait
)

// ClientOptions configures a Mieru Client targeting a single server address
// (with optional port hopping across ServerPorts).
type ClientOptions struct {
	Dialer         N.Dialer
	ServerAddress  M.Socksaddr
	ServerPorts    []string
	Username       string
	Password       string
	HashedPassword string
	Multiplexing   MultiplexingLevel
	HandshakeMode  HandshakeMode
	TrafficPattern *TrafficPattern
	Hostname       string // optional host identifier for deterministic defaults; random if empty
	TimeFunc       func() time.Time
	Logger         logger.ContextLogger
}

var _ N.Dialer = (*Client)(nil)

var ErrClientClosed = E.New("mieru: client closed")

type Client struct {
	dialer               N.Dialer
	serverAddr           M.Socksaddr
	serverPorts          []uint16
	username             string
	keys                 *keyCache
	multiplexFactor      int
	handshakeMode        HandshakeMode
	pattern              *EffectiveTrafficPattern
	lowEntropyPaddingBit uint8
	timeFunc             func() time.Time
	logger               logger.ContextLogger
	idleDuration         time.Duration
	volumeLimit          int64
	closeIdle            atomic.Bool

	access           sync.Mutex
	underlays        []*tcpUnderlay
	closed           bool
	maintenanceTimer *time.Timer
	timerGen         uint64
}

// NewClient constructs a validated Mieru Client without starting background
// goroutines.
func NewClient(options ClientOptions) (*Client, error) {
	hashedPassword, err := resolveHashedPassword(options.Username, options.Password, options.HashedPassword)
	if err != nil {
		return nil, err
	}
	serverAddr, serverPorts, err := resolveServerConfig(options.ServerAddress, options.ServerPorts)
	if err != nil {
		return nil, err
	}
	hostname := resolveHostname(options.Hostname)
	pattern, err := resolveTrafficPattern(options.TrafficPattern, hostname)
	if err != nil {
		return nil, err
	}
	dialer := options.Dialer
	if dialer == nil {
		dialer = N.SystemDialer
	}
	timeFunc := options.TimeFunc
	if timeFunc == nil {
		timeFunc = time.Now
	}
	log := options.Logger
	if log == nil {
		log = logger.NOP()
	}
	factor := options.Multiplexing.factor()
	idleSecs := 120 + fixedInt(61, options.Username+" clientIdle")

	return &Client{
		dialer:               dialer,
		serverAddr:           serverAddr,
		serverPorts:          serverPorts,
		username:             options.Username,
		keys:                 newKeyCache(hashedPassword),
		multiplexFactor:      factor,
		handshakeMode:        options.HandshakeMode,
		pattern:              pattern,
		lowEntropyPaddingBit: lowEntropyPaddingBit(hostname),
		timeFunc:             timeFunc,
		logger:               log,
		idleDuration:         time.Duration(idleSecs) * time.Second,
		volumeLimit:          int64(512<<20) << factor,
	}, nil
}

func (c *Client) ensureMaintenanceTimerLocked() {
	if c.closed || c.maintenanceTimer != nil || len(c.underlays) == 0 {
		return
	}
	c.timerGen++
	gen := c.timerGen
	c.maintenanceTimer = time.AfterFunc(underlaySweepInterval, func() {
		c.retireUnderlays(gen)
	})
}

func (c *Client) stopMaintenanceTimerLocked() {
	if c.maintenanceTimer != nil {
		c.maintenanceTimer.Stop()
		c.maintenanceTimer = nil
	}
	c.timerGen++
}

func (c *Client) removeUnderlay(target *tcpUnderlay) {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	kept := c.underlays[:0]
	for _, underlay := range c.underlays {
		if underlay != target && !underlay.isClosed() {
			kept = append(kept, underlay)
		}
	}
	c.underlays = kept
	if len(c.underlays) == 0 {
		c.stopMaintenanceTimerLocked()
	}
	c.access.Unlock()
}

// Reset closes all active underlays while keeping the client usable for
// subsequent dials (for example after a network interface change).
func (c *Client) Reset() {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	underlays := slices.Clone(c.underlays)
	c.underlays = nil
	c.stopMaintenanceTimerLocked()
	c.access.Unlock()

	if len(underlays) > 0 {
		c.logger.Debug("mieru: resetting client, closing ", len(underlays), " underlay(s)")
	}
	for _, underlay := range underlays {
		_ = underlay.Close()
	}
}

// SetKeepIdleConnections controls whether idle underlays are kept in the pool.
// Passing false retires idle underlays as soon as their queued writes finish.
func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

// CloseIdleConnections retires idle underlays immediately. Their writers flush
// queued data before closing the transport and removing it from the pool.
func (c *Client) CloseIdleConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return
	}
	for _, underlay := range c.underlays {
		underlay.access.Lock()
		if underlay.idleLocked() {
			underlay.drainLocked(c.idleDuration)
		}
		underlay.access.Unlock()
	}
}

// Close shuts down the client pool and closes all active TCP underlays.
// It is safe to call concurrently and re-entrantly from close callbacks.
func (c *Client) Close() error {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil
	}
	c.closed = true
	underlays := slices.Clone(c.underlays)
	c.underlays = nil
	c.stopMaintenanceTimerLocked()
	c.access.Unlock()

	if len(underlays) > 0 {
		c.logger.Debug("mieru: closing client, closing ", len(underlays), " underlay(s)")
	}
	for _, underlay := range underlays {
		_ = underlay.Close()
	}
	return nil
}

func (c *Client) retireUnderlays(timerGen uint64) {
	now := c.timeFunc()
	closeIdle := c.closeIdle.Load()

	c.access.Lock()
	if timerGen != 0 {
		if c.closed || c.timerGen != timerGen {
			c.access.Unlock()
			return
		}
	} else if c.closed {
		c.access.Unlock()
		return
	}

	kept := c.underlays[:0]
	for _, underlay := range c.underlays {
		if underlay.isClosed() {
			continue
		}
		inBytes := underlay.inBytes.Load()
		outBytes := underlay.outBytes.Load()

		underlay.access.Lock()
		idle := underlay.idleLocked()
		if !underlay.disabled {
			if inBytes > c.volumeLimit || outBytes > c.volumeLimit {
				underlay.disabled = true
				underlay.disabledAt = now
			} else if idle && now.Sub(underlay.lastActivity()) >= c.idleDuration {
				underlay.disabled = true
				underlay.disabledAt = now
			}
		}
		closeOnIdle := closeIdle && (underlay.warmupDone == nil || underlay.disabled)
		if idle && (closeOnIdle || (underlay.disabled && now.Sub(underlay.disabledAt) >= c.idleDuration)) {
			underlay.drainLocked(c.idleDuration)
		}
		underlay.access.Unlock()
		kept = append(kept, underlay)
	}
	c.underlays = kept
	if len(c.underlays) == 0 {
		if timerGen != 0 {
			c.maintenanceTimer = nil
		} else {
			c.stopMaintenanceTimerLocked()
		}
	} else if timerGen != 0 {
		c.maintenanceTimer.Reset(underlaySweepInterval)
	}
	c.access.Unlock()
}

func (c *Client) pickServerAddress() M.Socksaddr {
	if len(c.serverPorts) == 0 {
		return c.serverAddr
	}
	addr := c.serverAddr
	addr.Port = c.serverPorts[mrand.IntN(len(c.serverPorts))]
	return addr
}

func (c *Client) acquireSession(ctx context.Context) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keepSession := keepSessionFromContext(ctx) && c.multiplexFactor > 0
	c.retireUnderlays(0)

	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil, ErrClientClosed
	}
	var chosen *tcpUnderlay
	var eligible []*tcpUnderlay
	if c.multiplexFactor > 0 {
		for _, underlay := range c.underlays {
			if underlay.isClosed() {
				continue
			}
			underlay.access.Lock()
			ok := !underlay.disabled && !underlay.closedFlag
			if ok && !keepSession && underlay.claimWarmupLocked() {
				chosen = underlay
			}
			underlay.access.Unlock()
			if chosen != nil {
				break
			}
			if ok {
				eligible = append(eligible, underlay)
			}
		}
	}
	if chosen == nil && len(eligible) > 0 {
		r := mrand.IntN(len(eligible)*c.multiplexFactor + 1)
		if r < len(eligible)*c.multiplexFactor {
			candidate := eligible[r/c.multiplexFactor]
			if candidate.addPending() {
				chosen = candidate
			}
		}
	}
	c.access.Unlock()

	if chosen != nil {
		session, err := chosen.openClientSession(keepSession)
		chosen.donePending()
		if err == nil {
			c.attachSessionCloseHook(session, chosen)
			if ctxErr := ctx.Err(); ctxErr != nil {
				_ = session.Close()
				return nil, ctxErr
			}
			return session, nil
		}
	}

	underlay, err := c.dialUnderlay(ctx)
	if err != nil {
		return nil, err
	}
	session, err := underlay.openClientSession(keepSession)
	underlay.donePending()
	if err != nil {
		_ = underlay.Close()
		return nil, err
	}
	c.attachSessionCloseHook(session, underlay)
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = session.Close()
		return nil, ctxErr
	}
	return session, nil
}

func (c *Client) attachSessionCloseHook(session *Session, underlay *tcpUnderlay) {
	if c.multiplexFactor == 0 {
		// MULTIPLEXING_OFF: never schedule other sessions on this underlay; close it when this session finishes.
		underlay.access.Lock()
		underlay.disabled = true
		underlay.disabledAt = c.timeFunc()
		underlay.access.Unlock()
	}
	session.NotifyClose(func() {
		if c.multiplexFactor == 0 || c.closeIdle.Load() {
			underlay.access.Lock()
			if underlay.warmupDone == nil && underlay.idleLocked() {
				underlay.drainLocked(c.idleDuration)
			}
			underlay.access.Unlock()
		}
	})
}

func (c *Client) dialUnderlay(ctx context.Context) (*tcpUnderlay, error) {
	endpoint := c.pickServerAddress()
	conn, err := c.dialer.DialContext(ctx, N.NetworkTCP, endpoint)
	if err != nil {
		c.logger.DebugContext(ctx, "mieru: dial tcp underlay ", endpoint, " failed: ", err)
		return nil, err
	}

	window := roundTimeWindow(c.timeFunc())
	key, aead, err := c.keys.get(window)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sendCipher, err := newStreamCipher(key, aead, c.username, &c.pattern.Nonce)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	recvCipher := sendCipher.cloneForReverse(nil)

	var underlay *tcpUnderlay
	underlay = newTCPUnderlay(tcpUnderlayConfig{
		conn:                 conn,
		isClient:             true,
		username:             c.username,
		sendCipher:           sendCipher,
		recvCipher:           recvCipher,
		pattern:              c.pattern,
		lowEntropyPaddingBit: c.lowEntropyPaddingBit,
		timeFunc:             c.timeFunc,
		logger:               c.logger,
		onClose: func() {
			c.removeUnderlay(underlay)
		},
	})
	underlay.addPending()
	underlay.start()

	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		underlay.donePending()
		_ = underlay.Close()
		return nil, ErrClientClosed
	}
	c.underlays = append(c.underlays, underlay)
	c.ensureMaintenanceTimerLocked()
	c.access.Unlock()

	return underlay, nil
}

// DialContext opens a proxied TCP connection or connected UDP PacketConn.
func (c *Client) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	network = N.NetworkName(network)
	switch network {
	case N.NetworkTCP:
		if c.handshakeMode == HandshakeNoWait {
			return c.DialEarlyConn(ctx, destination)
		}
		return c.DialConn(ctx, destination)
	case N.NetworkUDP:
		var (
			packetConn *PacketConn
			err        error
		)
		if c.handshakeMode == HandshakeNoWait {
			packetConn, err = c.dialUDPEarly(ctx, destination)
		} else {
			packetConn, err = c.dialUDPStandard(ctx, destination)
		}
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(packetConn, destination), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

// ListenPacket opens a per-packet UDP Associate session over Mieru.
func (c *Client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if c.handshakeMode == HandshakeNoWait {
		return c.dialUDPEarly(ctx, destination)
	}
	return c.dialUDPStandard(ctx, destination)
}

// DialConn opens an eager 1-RTT TCP connection (standard SOCKS5 CONNECT
// handshake) regardless of the client's default HandshakeMode.
func (c *Client) DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	return c.dialTCPStandard(ctx, destination)
}

// DialEarlyConn opens a 0-RTT TCP connection (HandshakeNoWait) regardless of
// the client's default HandshakeMode.
func (c *Client) DialEarlyConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := c.acquireSession(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = session.Close()
		return nil, err
	}
	return newClientEarlyConn(session, destination), nil
}

// DialPacketConn opens an eager 1-RTT UDP Associate PacketConn (standard
// SOCKS5 UDP ASSOCIATE handshake) regardless of the client's default HandshakeMode.
func (c *Client) DialPacketConn(ctx context.Context, destination M.Socksaddr) (N.NetPacketConn, error) {
	return c.dialUDPStandard(ctx, destination)
}

// DialEarlyPacketConn opens a 0-RTT UDP Associate PacketConn (HandshakeNoWait)
// regardless of the client's default HandshakeMode.
func (c *Client) DialEarlyPacketConn(ctx context.Context, destination M.Socksaddr) (N.NetPacketConn, error) {
	return c.dialUDPEarly(ctx, destination)
}

func (c *Client) dialTCPStandard(ctx context.Context, destination M.Socksaddr) (result net.Conn, err error) {
	session, err := c.acquireSession(ctx)
	if err != nil {
		return nil, err
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = session.Close()
		})
		defer func() {
			if !stop() {
				_ = session.Close()
				result = nil
				err = ctx.Err()
			}
		}()
	}
	if _, err = clientSocks5Handshake(session, socks5.CommandConnect, destination); err != nil {
		_ = session.Close()
		return nil, err
	}
	return session, nil
}

func normalizeUDPAssociateDest(destination M.Socksaddr) M.Socksaddr {
	if !destination.IsValid() {
		return M.SocksaddrFrom(netip.IPv4Unspecified(), 0)
	}
	return destination
}

func (c *Client) dialUDPStandard(ctx context.Context, destination M.Socksaddr) (result *PacketConn, err error) {
	session, err := c.acquireSession(ctx)
	if err != nil {
		return nil, err
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = session.Close()
		})
		defer func() {
			if !stop() {
				_ = session.Close()
				result = nil
				err = ctx.Err()
			}
		}()
	}
	if _, err = clientSocks5Handshake(session, socks5.CommandUDPAssociate, normalizeUDPAssociateDest(destination)); err != nil {
		_ = session.Close()
		return nil, err
	}
	return newPacketConn(session, nil, false, M.Socksaddr{}), nil
}

func (c *Client) dialUDPEarly(ctx context.Context, destination M.Socksaddr) (*PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := c.acquireSession(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = session.Close()
		return nil, err
	}
	return newPacketConn(session, nil, true, normalizeUDPAssociateDest(destination)), nil
}
