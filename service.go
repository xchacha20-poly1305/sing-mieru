package mieru

import (
	std_bufio "bufio"
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/cache"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

const (
	minServiceTCPIdleTimeout = 60 * time.Second
	defaultServiceUDPTimeout = 10 * time.Second
	ipCacheMaxSize           = 16384
	ipCacheMaxUsersPerIP     = 16
)

var (
	ErrInvalidService  = E.New("mieru: invalid service configuration")
	ErrServiceClosed   = E.New("mieru: service closed")
	ErrDuplicateUser   = E.New("mieru: duplicate username")
	ErrUnexpectedFirst = E.New("mieru: first segment must be openSessionRequest")
)

type HandlerEx interface {
	N.TCPConnectionHandlerEx
	N.UDPConnectionHandlerEx
}

type User[U comparable] struct {
	User           U
	Username       string
	Password       string
	HashedPassword string // optional 64-char hex; takes precedence if non-empty
}

// ServiceOptions configures a Mieru Service.
type ServiceOptions struct {
	Handler           HandlerEx
	TrafficPattern    *TrafficPattern
	Hostname          string        // optional host identifier for deterministic defaults; random if empty
	TCPIdleTimeout    time.Duration // 0 disables; otherwise must be >= 60s
	UDPTimeout        time.Duration // UDP ASSOCIATE first-packet & idle timeout; default 10s
	DisableProbeDrain bool          // optional escape hatch for fast unit tests; false (drain enabled) by default
	TimeFunc          func() time.Time
	Logger            logger.ContextLogger
}

type serviceUser[U comparable] struct {
	id       U
	username string
	keys     *keyCache
}

type userRegistry[U comparable] struct {
	version uint64
	users   []*serviceUser[U]
	byName  map[string]*serviceUser[U]
}

func compileUserRegistry[U comparable](users []User[U], version uint64) (*userRegistry[U], error) {
	seen := make(map[string]struct{}, len(users))
	compiled := make([]*serviceUser[U], 0, len(users))
	byName := make(map[string]*serviceUser[U], len(users))

	for _, user := range users {
		if _, duplicated := seen[user.Username]; duplicated {
			return nil, E.Cause(ErrDuplicateUser, user.Username)
		}
		hashed, err := resolveHashedPassword(user.Username, user.Password, user.HashedPassword)
		if err != nil {
			return nil, err
		}
		seen[user.Username] = struct{}{}
		su := &serviceUser[U]{
			id:       user.User,
			username: user.Username,
			keys:     newKeyCache(hashed),
		}
		compiled = append(compiled, su)
		byName[user.Username] = su
	}
	slices.SortFunc(compiled, func(a, b *serviceUser[U]) int {
		return cmp.Compare(a.username, b.username)
	})
	return &userRegistry[U]{
		version: version,
		users:   compiled,
		byName:  byName,
	}, nil
}

type ipUserCache struct {
	writeAccess sync.Mutex
	cache       *cache.LruCache[[16]byte, []string]
}

func newIPUserCache() *ipUserCache {
	return &ipUserCache{
		cache: cache.New[[16]byte, []string](
			cache.WithSize[[16]byte, []string](ipCacheMaxSize),
		),
	}
}

func canonicalIPKey(addr net.Addr) ([16]byte, bool) {
	if addr == nil {
		return [16]byte{}, false
	}
	ip := M.AddrFromNet(addr)
	if !ip.IsValid() {
		return [16]byte{}, false
	}
	return ip.As16(), true
}

func (c *ipUserCache) lookup(ip [16]byte) []string {
	users, loaded := c.cache.Load(ip)
	if !loaded {
		return nil
	}
	return users
}

func (c *ipUserCache) record(ip [16]byte, username string) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()

	existing, _ := c.cache.Load(ip)
	if len(existing) > 0 && existing[0] == username {
		return
	}
	idx := slices.Index(existing, username)
	var updated []string
	if idx >= 0 {
		updated = make([]string, len(existing))
		updated[0] = username
		copy(updated[1:idx+1], existing[:idx])
		copy(updated[idx+1:], existing[idx+1:])
	} else {
		newLen := min(len(existing)+1, ipCacheMaxUsersPerIP)
		updated = make([]string, newLen)
		updated[0] = username
		copy(updated[1:], existing[:newLen-1])
	}
	c.cache.Store(ip, updated)
}

// Service handles Mieru TCP underlay connections passed via NewConnection and
// dispatches logical sessions to HandlerEx with authenticated user IDs of type U.
type Service[U comparable] struct {
	handler              HandlerEx
	pattern              *EffectiveTrafficPattern
	lowEntropyPaddingBit uint8
	tcpIdleTimeout       time.Duration
	udpTimeout           time.Duration
	disableProbeDrain    bool
	timeFunc             func() time.Time
	logger               logger.ContextLogger
	firstReadTimeout     time.Duration

	userUpdateAccess sync.Mutex
	registry         atomic.Pointer[userRegistry[U]]
	regVersion       uint64
	replay           *replayCache
	ipCache          *ipUserCache

	access       sync.Mutex
	pendingConns map[net.Conn]struct{}
	underlays    map[*tcpUnderlay]struct{}
	closed       bool
}

// NewService constructs a validated Mieru Service with an initially empty user
// table. Call UpdateUsers to load or hot-reload authorized users.
func NewService[U comparable](options ServiceOptions) (*Service[U], error) {
	if options.Handler == nil {
		return nil, E.Cause(ErrInvalidService, "handler is required")
	}
	if options.TCPIdleTimeout > 0 && options.TCPIdleTimeout < minServiceTCPIdleTimeout {
		return nil, E.Cause(ErrInvalidService, "tcpIdleTimeout must be 0 or >= 60s")
	}
	hostname := resolveHostname(options.Hostname)
	pattern, err := resolveTrafficPattern(options.TrafficPattern, hostname)
	if err != nil {
		return nil, err
	}
	udpTimeout := options.UDPTimeout
	if udpTimeout <= 0 {
		udpTimeout = defaultServiceUDPTimeout
	}
	timeFunc := options.TimeFunc
	if timeFunc == nil {
		timeFunc = time.Now
	}
	log := options.Logger
	if log == nil {
		log = logger.NOP()
	}
	firstReadSec := 60 + fixedInt(61, "serverFirstRead "+singMieruVersion)

	emptyReg, err := compileUserRegistry[U](nil, 0)
	if err != nil {
		return nil, err
	}

	s := &Service[U]{
		handler:              options.Handler,
		pattern:              pattern,
		lowEntropyPaddingBit: lowEntropyPaddingBit(hostname),
		tcpIdleTimeout:       options.TCPIdleTimeout,
		udpTimeout:           udpTimeout,
		disableProbeDrain:    options.DisableProbeDrain,
		timeFunc:             timeFunc,
		logger:               log,
		firstReadTimeout:     time.Duration(firstReadSec) * time.Second,
		replay:               newReplayCache(timeFunc),
		ipCache:              newIPUserCache(),
		pendingConns:         make(map[net.Conn]struct{}),
		underlays:            make(map[*tcpUnderlay]struct{}),
	}
	s.registry.Store(emptyReg)
	return s, nil
}

// UpdateUsers hot-reloads the service user table atomically in version order.
// An empty slice clears all users. Invalid usernames, invalid passwords/hashes,
// or duplicate usernames return an explicit error without modifying the active table.
func (s *Service[U]) UpdateUsers(users []User[U]) error {
	s.userUpdateAccess.Lock()
	defer s.userUpdateAccess.Unlock()
	nextVer := s.regVersion + 1
	reg, err := compileUserRegistry(users, nextVer)
	if err != nil {
		return err
	}
	s.regVersion = nextVer
	s.registry.Store(reg)
	return nil
}

// Close closes all pending handshake connections and active underlays.
// It is safe to call concurrently and re-entrantly from close callbacks.
func (s *Service[U]) Close() error {
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		return nil
	}
	s.closed = true
	pending := make([]net.Conn, 0, len(s.pendingConns))
	for conn := range s.pendingConns {
		pending = append(pending, conn)
	}
	clear(s.pendingConns)
	underlays := make([]*tcpUnderlay, 0, len(s.underlays))
	for underlay := range s.underlays {
		underlays = append(underlays, underlay)
	}
	s.access.Unlock()

	for _, conn := range pending {
		_ = conn.Close()
	}
	for _, underlay := range underlays {
		_ = underlay.Close()
	}
	return nil
}

func (s *Service[U]) NewConnection(ctx context.Context, conn net.Conn, source M.Socksaddr, onClose N.CloseHandlerFunc) error {
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		_ = conn.Close()
		return ErrServiceClosed
	}
	s.pendingConns[conn] = struct{}{}
	s.access.Unlock()

	pendingTracked := true
	defer func() {
		if pendingTracked {
			s.access.Lock()
			delete(s.pendingConns, conn)
			s.access.Unlock()
		}
	}()

	var stopHandshakeCtx func() bool
	if ctx.Done() != nil {
		if err := ctx.Err(); err != nil {
			_ = conn.Close()
			return err
		}
		stopHandshakeCtx = context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		defer func() {
			if stopHandshakeCtx != nil {
				stopHandshakeCtx()
			}
		}()
	}

	if !source.IsValid() && conn.RemoteAddr() != nil {
		source = M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap()
	}

	_ = conn.SetReadDeadline(time.Now().Add(s.firstReadTimeout))
	var firstHeader [nonceSize + metadataSize + aeadOverhead]byte
	if _, err := io.ReadFull(conn, firstHeader[:]); err != nil {
		if !E.IsClosedOrCanceled(err) {
			s.logger.DebugContext(ctx, E.Cause(err, "mieru: read initial header from ", source))
		}
		_ = conn.Close()
		return err
	}

	// Fast reject known replays before decryption without inserting unauthenticated data.
	if s.replay.contains(firstHeader[:]) {
		s.logger.DebugContext(ctx, "mieru: replay detected from ", source)
		s.drainAndClose(ctx, conn, source)
		return ErrReplayDetected
	}

	now := s.timeFunc()
	ipKey, hasIP := canonicalIPKey(conn.RemoteAddr())
	if !hasIP && source.IsIP() {
		ipKey = source.Addr.As16()
		hasIP = true
	}

	var (
		authedUser *serviceUser[U]
		recvCipher *streamCipher
		plainMeta  [metadataSize]byte
		meta       segmentMeta
	)
	for {
		reg := s.registry.Load()
		var loaded bool
		authedUser, recvCipher, loaded = s.discoverUser(reg, ipKey, hasIP, firstHeader[:], plainMeta[:0], now)
		if loaded {
			break
		}
		// Spec §8.2: retry once if user table reloaded concurrently.
		if s.registry.Load() != reg {
			continue
		}
		s.logger.DebugContext(ctx, "mieru: authentication failed from ", source)
		s.drainAndClose(ctx, conn, source)
		return ErrDecryptFailed
	}

	var err error
	meta, err = unmarshalSegmentMeta(plainMeta[:])
	if err != nil {
		s.logger.DebugContext(ctx, E.Cause(err, "mieru: invalid initial metadata from ", source))
		_ = conn.Close()
		return err
	}
	if !validateTimestamp(meta.timestamp, now) {
		s.logger.DebugContext(ctx, "mieru: metadata timestamp out of window from ", source, " user=", authedUser.username)
		_ = conn.Close()
		return ErrInvalidTime
	}
	if meta.protocol != protoOpenSessionRequest {
		s.logger.DebugContext(ctx, "mieru: unexpected first segment protocol ", meta.protocol, " from ", source, " user=", authedUser.username)
		_ = conn.Close()
		return ErrUnexpectedFirst
	}

	// Commit authenticated initial header to replay cache (also rejects concurrent replays).
	if s.replay.checkAndInsert(firstHeader[:]) {
		s.logger.DebugContext(ctx, "mieru: replay detected from ", source, " user=", authedUser.username)
		s.drainAndClose(ctx, conn, source)
		return ErrReplayDetected
	}

	var discard [maxPaddingLen]byte
	firstPayload, bodyBytes, err := readSegmentBody(conn, recvCipher, meta, discard[:])
	if err != nil {
		s.logger.DebugContext(ctx, E.Cause(err, "mieru: read initial segment body from ", source, " user=", authedUser.username))
		if errors.Is(err, ErrDecryptFailed) {
			s.drainAndClose(ctx, conn, source)
		} else {
			_ = conn.Close()
		}
		return err
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Commit source-IP cache only after full first segment authentication succeeds (Spec §5.1).
	if hasIP {
		s.ipCache.record(ipKey, authedUser.username)
	}

	sendCipher := recvCipher.cloneForReverse(&s.pattern.Nonce)

	var underlay *tcpUnderlay
	underlay = newTCPUnderlay(tcpUnderlayConfig{
		ctx:                  ctx,
		conn:                 conn,
		isClient:             false,
		username:             authedUser.username,
		sendCipher:           sendCipher,
		recvCipher:           recvCipher,
		pattern:              s.pattern,
		lowEntropyPaddingBit: s.lowEntropyPaddingBit,
		tcpIdleTimeout:       s.tcpIdleTimeout,
		timeFunc:             s.timeFunc,
		logger:               s.logger,
		onNewSession: func(sess *Session) {
			s.handleSession(ctx, sess, authedUser.id, source)
		},
		onClose: func() {
			s.access.Lock()
			delete(s.underlays, underlay)
			s.access.Unlock()
		},
	})
	underlay.inBytes.Add(int64(len(firstHeader) + bodyBytes))

	s.access.Lock()
	delete(s.pendingConns, conn)
	pendingTracked = false
	if s.closed {
		s.access.Unlock()
		if firstPayload != nil {
			firstPayload.Release()
		}
		_ = conn.Close()
		return ErrServiceClosed
	}
	s.underlays[underlay] = struct{}{}
	s.access.Unlock()

	if stopHandshakeCtx != nil {
		stopHandshakeCtx()
		stopHandshakeCtx = nil
	}

	if onClose != nil {
		onClose = N.OnceClose(onClose)
	}

	initialSession, created := underlay.registerServerSession(meta.sessionID, meta, firstPayload)
	underlay.start()

	if created {
		go s.handleSession(ctx, initialSession, authedUser.id, source)
	}

	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = underlay.Close()
		})
		defer stop()
	}

	underlay.wait()
	underlay.access.Lock()
	closeErr := underlay.closeErr
	underlay.access.Unlock()
	if errors.Is(closeErr, io.EOF) || errors.Is(closeErr, ErrUnderlayClosed) || E.IsClosedOrCanceled(closeErr) {
		closeErr = nil
	} else if closeErr != nil {
		s.logger.DebugContext(ctx, E.Cause(closeErr, "mieru: underlay closed from ", source))
	}
	if onClose != nil {
		onClose(closeErr)
	}
	return nil
}

func (s *Service[U]) discoverUser(
	reg *userRegistry[U],
	ipKey [16]byte,
	hasIP bool,
	firstHeader []byte,
	plainOut []byte,
	now time.Time,
) (*serviceUser[U], *streamCipher, bool) {
	if reg == nil || len(reg.users) == 0 {
		return nil, nil, false
	}
	windows := candidateTimeWindows(now)
	tried := make(map[string]struct{})

	tryUser := func(u *serviceUser[U]) (*streamCipher, bool) {
		if !matchUserHint(u.username, firstHeader[:nonceSize]) {
			return nil, false
		}
		for _, window := range windows {
			key, aead, err := u.keys.get(window)
			if err != nil {
				continue
			}
			cipher, err := newStreamCipher(key, aead, u.username, nil)
			if err != nil {
				continue
			}
			if plain, err := cipher.open(plainOut, firstHeader); err == nil && len(plain) == metadataSize {
				return cipher, true
			}
		}
		return nil, false
	}

	if hasIP {
		for _, name := range s.ipCache.lookup(ipKey) {
			user, loaded := reg.byName[name]
			if !loaded {
				continue
			}
			tried[name] = struct{}{}
			if cipher, loaded := tryUser(user); loaded {
				return user, cipher, true
			}
		}
	}

	for _, user := range reg.users {
		if _, loaded := tried[user.username]; loaded {
			continue
		}
		if cipher, loaded := tryUser(user); loaded {
			return user, cipher, true
		}
	}
	return nil, nil, false
}

// drainAndClose implements active-probing defense (Spec §5.6) before closing
// an unauthenticated or replayed TCP connection.
func (s *Service[U]) drainAndClose(ctx context.Context, conn net.Conn, source M.Socksaddr) {
	defer conn.Close()
	if s.disableProbeDrain {
		return
	}
	s.logger.DebugContext(ctx, "mieru: draining probe connection from ", source)
	deadlineMs := min(uniformRange(1000, 10000)+fixedInt(50000, "probeDrainTimeout "+singMieruVersion), 60000)
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(deadlineMs) * time.Millisecond))

	bufSize := 1 << (12 + fixedInt(4, "probeDrainBuf "+singMieruVersion)) // 4, 8, 16, or 32 KiB
	discard := buf.NewSize(bufSize)
	defer discard.Release()
	discardBytes := discard.FreeBytes()
	threshold := uniformRange(0, bufSize-254) + fixedInt(256, "probeDrainThreshold "+singMieruVersion)

	total := 0
	for total < threshold {
		n, err := conn.Read(discardBytes)
		total += n
		if err != nil {
			return
		}
	}
}

func (s *Service[U]) handleSession(ctx context.Context, session *Session, user U, source M.Socksaddr) {
	userCtx := auth.ContextWithUser(ctx, user)
	sessionOnClose := N.OnceClose(func(err error) {
		_ = session.Close()
	})

	_ = session.SetReadDeadline(time.Now().Add(socksHandshakeTimeout))
	reader := std_bufio.NewReader(session)
	request, err := socks5.ReadRequest(reader)
	if err != nil {
		if !E.IsClosedOrCanceled(err) {
			s.logger.ErrorContext(userCtx, E.Cause(err, "mieru: read socks5 request from ", source))
		}
		_ = session.Close()
		return
	}
	_ = session.SetReadDeadline(time.Time{})

	// Preserve any unread pipelined bytes from std_bufio.Reader in an owned *buf.Buffer.
	var cached *buf.Buffer
	if buffered := reader.Buffered(); buffered > 0 {
		cached = buf.NewSize(buffered)
		if _, err := cached.ReadFullFrom(reader, buffered); err != nil {
			cached.Release()
			if !E.IsClosedOrCanceled(err) {
				s.logger.ErrorContext(userCtx, E.Cause(err, "mieru: read buffered socks5 payload from ", source))
			}
			_ = session.Close()
			return
		}
	}

	switch request.Command {
	case socks5.CommandConnect:
		lazyConn := newServerLazyConn(session, cached)
		s.handler.NewConnectionEx(userCtx, lazyConn, source, request.Destination, sessionOnClose)

	case socks5.CommandUDPAssociate:
		// Send UDP ASSOCIATE success reply eagerly so standard 1-RTT clients
		// immediately begin sending encapsulated UDP datagrams.
		if err := socks5.WriteResponse(session, socks5.Response{
			ReplyCode: socks5.ReplyCodeSuccess,
			Bind:      M.SocksaddrFrom(netip.IPv4Unspecified(), 0),
		}); err != nil {
			if cached != nil {
				cached.Release()
			}
			if !E.IsClosedOrCanceled(err) {
				s.logger.ErrorContext(userCtx, E.Cause(err, "mieru: write socks5 udp associate response to ", source))
			}
			_ = session.Close()
			return
		}
		packetConn := newPacketConn(session, cached, false, M.Socksaddr{})
		if s.udpTimeout > 0 {
			_ = packetConn.SetReadDeadline(time.Now().Add(s.udpTimeout))
		}
		firstPacket, destination, err := packetConn.readPacketAlloc()
		if err != nil {
			if !E.IsClosedOrCanceled(err) {
				s.logger.ErrorContext(userCtx, E.Cause(err, "mieru: read first udp packet from ", source))
			}
			_ = packetConn.Close()
			return
		}
		if s.udpTimeout > 0 {
			_ = packetConn.SetReadDeadline(time.Time{})
		}
		var handoffConn N.PacketConn = newFirstPacketConn(packetConn, firstPacket, destination)
		if s.udpTimeout > 0 {
			userCtx, handoffConn = canceler.NewPacketConn(userCtx, handoffConn, s.udpTimeout)
		}
		s.handler.NewPacketConnectionEx(userCtx, handoffConn, source, destination, func(err error) {
			_ = common.Close(handoffConn)
			sessionOnClose(err)
		})

	default:
		if cached != nil {
			cached.Release()
		}
		s.logger.ErrorContext(userCtx, "mieru: unsupported socks5 command ", request.Command, " from ", source)
		_ = socks5.WriteResponse(session, socks5.Response{
			ReplyCode: socks5.ReplyCodeUnsupported,
		})
		_ = session.Close()
	}
}
