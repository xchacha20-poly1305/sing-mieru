package mieru

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	underlaySweepInterval  = 5 * time.Second
	maxCtrlQueueLen        = 4096
	maxSessionsPerUnderlay = 4096
)

var ErrUnderlayClosed = E.New("mieru: underlay closed")

type wireSegment struct {
	meta    segmentMeta
	payload *buf.Buffer // owned by the segment; nil when payloadLen == 0
}

func (s *wireSegment) release() {
	if s.payload != nil {
		s.payload.Release()
		s.payload = nil
	}
}

type tcpUnderlay struct {
	ctx                  context.Context
	conn                 net.Conn
	isClient             bool
	username             string
	sendCipher           *streamCipher
	recvCipher           *streamCipher
	pattern              *EffectiveTrafficPattern
	lowEntropyPaddingBit uint8
	tcpIdleTimeout       time.Duration
	timeFunc             func() time.Time
	logger               logger.ContextLogger
	onNewSession         func(*Session)
	onClose              func()

	access           sync.Mutex
	sessions         map[uint32]*Session
	sessionOrder     []uint32
	roundRobinIdx    int
	ctrlQueue        []wireSegment
	firstWriteDone   bool
	disabled         bool
	draining         atomic.Bool
	drainTimer       *time.Timer
	disabledAt       time.Time
	pendingSessions  int
	warmupDone       <-chan struct{}
	closedFlag       bool
	closeErr         error
	readLoopDone     chan struct{}
	writeLoopDone    chan struct{}
	closedCh         chan struct{}
	writeWakeup      chan struct{}
	lastActivityUnix atomic.Int64
	inBytes          atomic.Int64
	outBytes         atomic.Int64
	sweepStop        chan struct{}
}

type tcpUnderlayConfig struct {
	ctx                  context.Context
	conn                 net.Conn
	isClient             bool
	username             string
	sendCipher           *streamCipher
	recvCipher           *streamCipher
	pattern              *EffectiveTrafficPattern
	lowEntropyPaddingBit uint8
	tcpIdleTimeout       time.Duration
	timeFunc             func() time.Time
	logger               logger.ContextLogger
	onNewSession         func(*Session)
	onClose              func()
}

func newTCPUnderlay(cfg tcpUnderlayConfig) *tcpUnderlay {
	if cfg.ctx == nil {
		cfg.ctx = context.Background()
	}
	if cfg.pattern == nil {
		cfg.pattern = defaultEffectiveTrafficPattern()
	}
	if cfg.timeFunc == nil {
		cfg.timeFunc = time.Now
	}
	if cfg.logger == nil {
		cfg.logger = logger.NOP()
	}
	u := &tcpUnderlay{
		ctx:                  cfg.ctx,
		conn:                 cfg.conn,
		isClient:             cfg.isClient,
		username:             cfg.username,
		sendCipher:           cfg.sendCipher,
		recvCipher:           cfg.recvCipher,
		pattern:              cfg.pattern,
		lowEntropyPaddingBit: cfg.lowEntropyPaddingBit,
		tcpIdleTimeout:       cfg.tcpIdleTimeout,
		timeFunc:             cfg.timeFunc,
		logger:               cfg.logger,
		onNewSession:         cfg.onNewSession,
		onClose:              cfg.onClose,
		sessions:             make(map[uint32]*Session),
		readLoopDone:         make(chan struct{}),
		writeLoopDone:        make(chan struct{}),
		closedCh:             make(chan struct{}),
		writeWakeup:          make(chan struct{}, 1),
		sweepStop:            make(chan struct{}),
	}
	u.lastActivityUnix.Store(u.timeFunc().UnixNano())
	return u
}

func (u *tcpUnderlay) start() {
	go u.readLoop()
	go u.writeLoop()
	go u.maintenanceLoop()
}

func (u *tcpUnderlay) wait() {
	<-u.readLoopDone
	<-u.writeLoopDone
}

func (u *tcpUnderlay) touchActivity() {
	u.lastActivityUnix.Store(u.timeFunc().UnixNano())
}

func (u *tcpUnderlay) lastActivity() time.Time {
	return time.Unix(0, u.lastActivityUnix.Load())
}

func (u *tcpUnderlay) isClosed() bool {
	select {
	case <-u.closedCh:
		return true
	default:
		return false
	}
}

func (u *tcpUnderlay) signalWrite() {
	select {
	case u.writeWakeup <- struct{}{}:
	default:
	}
}

// closeWithError transitions the underlay to its terminal closed state once
// without holding locks or sync.Once while invoking session/underlay callbacks.
func (u *tcpUnderlay) closeWithError(err error) {
	u.access.Lock()
	if u.closedFlag {
		u.access.Unlock()
		return
	}
	u.closedFlag = true
	if u.drainTimer != nil {
		u.drainTimer.Stop()
	}
	if err == nil {
		err = ErrUnderlayClosed
	}
	u.closeErr = err
	sessions := make([]*Session, 0, len(u.sessions))
	for _, s := range u.sessions {
		sessions = append(sessions, s)
	}
	ctrl := u.ctrlQueue
	u.ctrlQueue = nil
	onClose := u.onClose
	u.access.Unlock()

	close(u.closedCh)
	close(u.sweepStop)
	_ = u.conn.Close()

	if errors.Is(err, ErrUnderlayClosed) || E.IsClosedOrCanceled(err) {
		u.logger.DebugContext(u.ctx, "mieru: tcp underlay closed for user ", u.username, ": ", err)
	} else {
		u.logger.ErrorContext(u.ctx, "mieru: tcp underlay closed with error for user ", u.username, ": ", err)
	}

	for i := range ctrl {
		ctrl[i].release()
	}
	for _, s := range sessions {
		s.abortFromUnderlay(err)
	}
	if onClose != nil {
		onClose()
	}
}

func (u *tcpUnderlay) Close() error {
	u.closeWithError(ErrUnderlayClosed)
	return nil
}

func (u *tcpUnderlay) idleLocked() bool {
	if u.pendingSessions != 0 || u.closedFlag || u.draining.Load() {
		return false
	}
	for _, session := range u.sessions {
		if !session.isClosed() {
			return false
		}
	}
	return true
}

// No new sessions may attach once the last session has queued its close.
// Keep the underlay tracked so Reset and Close can still interrupt a drain.
func (u *tcpUnderlay) drainLocked(timeout time.Duration) {
	u.disabled = true
	u.draining.Store(true)
	// Bound a blocked transport write even if the peer stops reading.
	u.drainTimer = time.AfterFunc(timeout, func() { _ = u.Close() })
	u.signalWrite()
}

// Reserve the next session before clearing the idle exemption, so a concurrent
// session close cannot drain the transport between selection and attachment.
func (u *tcpUnderlay) claimWarmupLocked() bool {
	select {
	case <-u.warmupDone:
		u.warmupDone = nil
		u.pendingSessions++
		return true
	default:
		return false
	}
}

func (u *tcpUnderlay) addPending() bool {
	u.access.Lock()
	defer u.access.Unlock()
	if u.closedFlag || u.disabled {
		return false
	}
	u.pendingSessions++
	return true
}

func (u *tcpUnderlay) donePending() {
	u.access.Lock()
	if u.pendingSessions > 0 {
		u.pendingSessions--
	}
	u.access.Unlock()
}

func (u *tcpUnderlay) openClientSession(keepSession bool) (*Session, error) {
	u.access.Lock()
	if u.closedFlag {
		u.access.Unlock()
		return nil, ErrUnderlayClosed
	}
	var sessionID uint32
	for {
		var raw [4]byte
		if _, err := rand.Read(raw[:]); err != nil {
			u.access.Unlock()
			return nil, err
		}
		sessionID = binary.BigEndian.Uint32(raw[:])
		if sessionID == 0 {
			continue
		}
		if _, exists := u.sessions[sessionID]; !exists {
			break
		}
	}
	s := newSession(u, sessionID, true)
	if keepSession {
		u.warmupDone = s.closedCh
	}
	u.sessions[sessionID] = s
	u.sessionOrder = append(u.sessionOrder, sessionID)
	u.access.Unlock()
	return s, nil
}

func (u *tcpUnderlay) registerServerSession(sessionID uint32, initialMeta segmentMeta, initialPayload *buf.Buffer) (*Session, bool) {
	u.access.Lock()
	if u.closedFlag {
		u.access.Unlock()
		if initialPayload != nil {
			initialPayload.Release()
		}
		return nil, false
	}
	if _, loaded := u.sessions[sessionID]; loaded {
		u.access.Unlock()
		if initialPayload != nil {
			initialPayload.Release()
		}
		u.logger.DebugContext(u.ctx, "mieru: duplicate session ID ", sessionID, " for user ", u.username)
		return nil, false
	}
	if len(u.sessions) >= maxSessionsPerUnderlay {
		u.access.Unlock()
		if initialPayload != nil {
			initialPayload.Release()
		}
		u.logger.DebugContext(u.ctx, "mieru: max sessions reached on underlay for user ", u.username, ", rejecting session ", sessionID)
		u.enqueueControl(wireSegment{
			meta: segmentMeta{
				protocol:   protoCloseSessionRequest,
				sessionID:  sessionID,
				seq:        0,
				statusCode: statusOK,
			},
		})
		return nil, false
	}
	s := newSession(u, sessionID, false)
	u.sessions[sessionID] = s
	u.sessionOrder = append(u.sessionOrder, sessionID)
	u.access.Unlock()

	s.handleOpenSessionRequest(initialMeta, initialPayload)
	return s, true
}

func (u *tcpUnderlay) enqueueControl(seg wireSegment) {
	u.access.Lock()
	if u.closedFlag || len(u.ctrlQueue) >= maxCtrlQueueLen {
		u.access.Unlock()
		seg.release()
		return
	}
	u.ctrlQueue = append(u.ctrlQueue, seg)
	u.access.Unlock()
	u.signalWrite()
}

func (u *tcpUnderlay) maintenanceLoop() {
	ticker := time.NewTicker(underlaySweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-u.sweepStop:
			return
		case <-ticker.C:
			u.sweepClosedSessions()
			if !u.isClient && u.tcpIdleTimeout > 0 {
				if u.timeFunc().Sub(u.lastActivity()) >= u.tcpIdleTimeout {
					u.logger.DebugContext(u.ctx, "mieru: tcp underlay idle timeout for user ", u.username)
					u.closeWithError(E.New("mieru: tcp underlay idle timeout"))
					return
				}
			}
		}
	}
}

func (u *tcpUnderlay) sweepClosedSessions() {
	u.access.Lock()
	defer u.access.Unlock()
	if len(u.sessions) == 0 {
		return
	}
	kept := u.sessionOrder[:0]
	for _, id := range u.sessionOrder {
		session, loaded := u.sessions[id]
		if !loaded {
			continue
		}
		if session.canSweep() {
			delete(u.sessions, id)
			continue
		}
		kept = append(kept, id)
	}
	u.sessionOrder = kept
	if len(u.sessionOrder) == 0 {
		u.roundRobinIdx = 0
	} else {
		u.roundRobinIdx %= len(u.sessionOrder)
	}
}

func (u *tcpUnderlay) readLoop() {
	defer close(u.readLoopDone)
	var discard [maxPaddingLen]byte
	var encryptedMetaBuf [nonceSize + metadataSize + aeadOverhead]byte
	var plainMetaBuf [metadataSize]byte

	for {
		metaWireLen := metadataSize + aeadOverhead
		if !u.recvCipher.hasNonce {
			metaWireLen += nonceSize
		}
		if _, err := io.ReadFull(u.conn, encryptedMetaBuf[:metaWireLen]); err != nil {
			u.closeWithError(err)
			return
		}
		u.inBytes.Add(int64(metaWireLen))
		u.touchActivity()

		plainMeta, err := u.recvCipher.open(plainMetaBuf[:0], encryptedMetaBuf[:metaWireLen])
		if err != nil {
			u.logger.ErrorContext(u.ctx, "mieru: decrypt segment metadata failed: ", err)
			u.closeWithError(err)
			return
		}
		meta, err := unmarshalSegmentMeta(plainMeta)
		if err != nil {
			u.logger.ErrorContext(u.ctx, "mieru: malformed segment metadata: ", err)
			u.closeWithError(err)
			return
		}
		if !validateTimestamp(meta.timestamp, u.timeFunc()) {
			u.logger.ErrorContext(u.ctx, "mieru: segment timestamp out of window: ", meta.timestamp)
			u.closeWithError(ErrInvalidTime)
			return
		}

		payload, wireBytes, err := readSegmentBody(u.conn, u.recvCipher, meta, discard[:])
		u.inBytes.Add(int64(wireBytes))
		u.touchActivity()
		if err != nil {
			if errors.Is(err, ErrDecryptFailed) || errors.Is(err, ErrInvalidLowEntropy) {
				u.logger.ErrorContext(u.ctx, "mieru: invalid segment body: ", err)
			}
			u.closeWithError(err)
			return
		}

		u.dispatchSegment(meta, payload)
	}
}

// readSegmentBody reads padding 1, optional encrypted/low-entropy payload + tag,
// and padding 2 for an already-decrypted metadata header.
func readSegmentBody(
	conn io.Reader,
	recvCipher *streamCipher,
	meta segmentMeta,
	discard []byte,
) (*buf.Buffer, int, error) {
	totalRead := 0

	// padding 1 (data/ACK metadata only; session metadata always has prefixLen == 0)
	if meta.prefixLen > 0 {
		if _, err := io.ReadFull(conn, discard[:meta.prefixLen]); err != nil {
			return nil, totalRead, err
		}
		totalRead += int(meta.prefixLen)
	}

	var payloadBuf *buf.Buffer
	if meta.payloadLen > 0 {
		wirePayloadLen := int(meta.payloadLen) + aeadOverhead
		encBuf := buf.NewSize(wirePayloadLen)
		if _, err := io.ReadFull(conn, encBuf.Extend(wirePayloadLen)); err != nil {
			encBuf.Release()
			return nil, totalRead, err
		}
		totalRead += wirePayloadLen

		payloadBuf = encBuf
		if isLowEntropyProtocol(meta.protocol) {
			encodedBody := encBuf.Bytes()[:meta.payloadLen]
			tag := encBuf.Bytes()[meta.payloadLen:]
			decodedBuf := buf.NewSize(int(meta.extractedPayloadLen) + aeadOverhead)
			decoded, err := decodeLowEntropy(
				decodedBuf.Extend(0),
				encodedBody,
				int(meta.extractedPayloadLen),
				meta.lowEntropyMode,
				meta.lowEntropyMask,
				meta.lowEntropyRotation,
			)
			if err != nil {
				decodedBuf.Release()
				encBuf.Release()
				return nil, totalRead, err
			}
			decoded = append(decoded, tag...)
			decodedBuf.Truncate(len(decoded))
			encBuf.Release()
			payloadBuf = decodedBuf
		}

		// Metadata has already consumed the nonce. Open the payload in place.
		ciphertext := payloadBuf.Bytes()
		plain, err := recvCipher.open(ciphertext[:0], ciphertext)
		if err != nil {
			payloadBuf.Release()
			return nil, totalRead, err
		}
		payloadBuf.Truncate(len(plain))
	}

	// padding 2
	if meta.suffixLen > 0 {
		if _, err := io.ReadFull(conn, discard[:meta.suffixLen]); err != nil {
			if payloadBuf != nil {
				payloadBuf.Release()
			}
			return nil, totalRead, err
		}
		totalRead += int(meta.suffixLen)
	}

	return payloadBuf, totalRead, nil
}

func (u *tcpUnderlay) dispatchSegment(meta segmentMeta, payload *buf.Buffer) {
	if isAckProtocol(meta.protocol) {
		if payload != nil {
			payload.Release()
		}
		return
	}

	switch meta.protocol {
	case protoOpenSessionRequest:
		if u.isClient {
			if payload != nil {
				payload.Release()
			}
			u.logger.DebugContext(u.ctx, "mieru: unexpected openSessionRequest on client for session ", meta.sessionID)
			return
		}
		s, created := u.registerServerSession(meta.sessionID, meta, payload)
		if created && u.onNewSession != nil {
			go u.onNewSession(s)
		}

	case protoOpenSessionResponse:
		if !u.isClient {
			if payload != nil {
				payload.Release()
			}
			u.logger.DebugContext(u.ctx, "mieru: unexpected openSessionResponse on server for session ", meta.sessionID)
			return
		}
		u.access.Lock()
		s := u.sessions[meta.sessionID]
		u.access.Unlock()
		if s == nil {
			if payload != nil {
				payload.Release()
			}
			u.logger.DebugContext(u.ctx, "mieru: openSessionResponse for unknown session ", meta.sessionID)
			return
		}
		s.handleOpenSessionResponse(meta, payload)

	case protoDataClientToServer, protoDataServerToClient,
		protoDataClientToServerLowEnt, protoDataServerToClientLowEnt:
		u.access.Lock()
		s := u.sessions[meta.sessionID]
		u.access.Unlock()
		if s == nil {
			if payload != nil {
				payload.Release()
			}
			u.logger.DebugContext(u.ctx, "mieru: data segment for unknown session ", meta.sessionID, ", sending close")
			// Spec §5.5: reply with closeSessionRequest for unknown sessionID.
			u.enqueueControl(wireSegment{
				meta: segmentMeta{
					protocol:   protoCloseSessionRequest,
					sessionID:  meta.sessionID,
					seq:        meta.unAckSeq,
					statusCode: statusOK,
				},
			})
			return
		}
		if !u.isClient && meta.protocol == protoDataClientToServerLowEnt {
			s.markPeerUsedLowEntropy()
		}
		s.handleDataSegment(meta, payload)

	case protoCloseSessionRequest:
		if payload != nil {
			payload.Release()
		}
		u.access.Lock()
		s := u.sessions[meta.sessionID]
		u.access.Unlock()
		if s != nil {
			s.handleCloseSessionRequest(meta)
		}

	case protoCloseSessionResponse:
		if payload != nil {
			payload.Release()
		}
		u.access.Lock()
		s := u.sessions[meta.sessionID]
		u.access.Unlock()
		if s != nil {
			s.handleCloseSessionResponse(meta)
		}

	default:
		if payload != nil {
			payload.Release()
		}
		u.logger.DebugContext(u.ctx, "mieru: ignoring unknown segment protocol ", meta.protocol, " for session ", meta.sessionID)
	}
}

func (u *tcpUnderlay) writeLoop() {
	defer close(u.writeLoopDone)
	var wireBuf *buf.Buffer
	defer func() { wireBuf.Release() }()

	for {
		// Sample before scanning: a concurrent Close may enqueue the last
		// segment just after this scan and wake us for another pass.
		draining := u.draining.Load()
		seg, owner, loaded := u.nextOutboundSegment()
		if !loaded {
			if draining {
				_ = u.Close()
				return
			}
			select {
			case <-u.closedCh:
				return
			case <-u.writeWakeup:
				continue
			}
		}

		var err error
		wireBuf, err = u.encodeAndWriteSegment(wireBuf, seg, owner)
		seg.release()
		if owner != nil {
			owner.afterSegmentWritten(seg.meta)
		}
		if err != nil {
			u.closeWithError(err)
			return
		}
	}
}

func (u *tcpUnderlay) nextOutboundSegment() (wireSegment, *Session, bool) {
	u.access.Lock()
	if u.closedFlag {
		u.access.Unlock()
		return wireSegment{}, nil, false
	}
	if len(u.ctrlQueue) > 0 {
		seg := u.ctrlQueue[0]
		copy(u.ctrlQueue, u.ctrlQueue[1:])
		u.ctrlQueue[len(u.ctrlQueue)-1] = wireSegment{}
		u.ctrlQueue = u.ctrlQueue[:len(u.ctrlQueue)-1]
		u.access.Unlock()
		return seg, nil, true
	}
	n := len(u.sessionOrder)
	if n == 0 {
		u.access.Unlock()
		return wireSegment{}, nil, false
	}
	start := u.roundRobinIdx % n
	candidates := make([]*Session, 0, n)
	for i := range n {
		id := u.sessionOrder[(start+i)%n]
		if s, ok := u.sessions[id]; ok {
			candidates = append(candidates, s)
		}
	}
	u.access.Unlock()

	for i, session := range candidates {
		if seg, loaded := session.popOutboundSegment(); loaded {
			u.access.Lock()
			if len(u.sessionOrder) > 0 {
				u.roundRobinIdx = (start + i + 1) % len(u.sessionOrder)
			}
			u.access.Unlock()
			return seg, session, true
		}
	}
	return wireSegment{}, nil, false
}

func (u *tcpUnderlay) encodeAndWriteSegment(wireBuf *buf.Buffer, seg wireSegment, owner *Session) (*buf.Buffer, error) {
	meta := seg.meta
	meta.timestamp = currentTimestampMinutes(u.timeFunc())

	isSession := isSessionProtocol(meta.protocol)
	var plainPayload []byte
	if seg.payload != nil {
		plainPayload = seg.payload.Bytes()
	}

	// Determine whether to apply low-entropy encoding on this data segment.
	useLE := false
	leMode := u.pattern.LowEntropy.Mode
	leRot := uint8(u.pattern.LowEntropy.MaskRotation)
	if !isSession && len(plainPayload) > 0 && leMode != LowEntropyModeOff && isDataProtocol(meta.protocol) {
		if u.isClient {
			useLE = true
		} else if owner != nil && owner.peerUsedLowEntropy.Load() {
			if len(plainPayload) <= leMode.maxTCPFragmentLen() {
				useLE = true
			}
		}
	}

	var (
		pad1Buf [maxPaddingLen]byte
		pad2Buf [maxPaddingLen]byte
		pad1    []byte
		pad2    []byte
	)
	if isSession {
		meta.prefixLen = 0
		pad2 = fillSessionPadding(pad2Buf[:], u.username, len(plainPayload), u.pattern.Padding.MaxEndPaddingLen)
		meta.suffixLen = uint8(len(pad2))
		meta.payloadLen = uint16(len(plainPayload))
	} else {
		p1Len := scaledPaddingLen(u.pattern.Padding.MaxMiddlePaddingLen)
		p2Len := scaledPaddingLen(u.pattern.Padding.MaxEndPaddingLen)
		if p1Len > 0 {
			pad1 = pad1Buf[:p1Len]
			fillRandomPadding(pad1)
		}
		if p2Len > 0 {
			pad2 = pad2Buf[:p2Len]
			fillRandomPadding(pad2)
		}
		meta.prefixLen = uint8(p1Len)
		meta.suffixLen = uint8(p2Len)

		if useLE {
			if u.isClient {
				meta.protocol = protoDataClientToServerLowEnt
			} else {
				meta.protocol = protoDataServerToClientLowEnt
			}
			halfMask, err := randomLowEntropyHalfMask(leMode)
			if err != nil {
				return wireBuf, err
			}
			encLen, err := lowEntropyEncodedLen(leMode, len(plainPayload))
			if err != nil {
				return wireBuf, err
			}
			meta.lowEntropyMode = leMode
			meta.lowEntropyMask = halfMask
			meta.lowEntropyRotation = leRot
			meta.extractedPayloadLen = uint16(len(plainPayload))
			meta.payloadLen = uint16(encLen)
		} else {
			meta.payloadLen = uint16(len(plainPayload))
		}
	}

	var plainMeta [metadataSize]byte
	if err := meta.marshal(plainMeta[:]); err != nil {
		return wireBuf, err
	}

	// Reuse one pooled allocation across writes, including both tags and
	// the largest padding so random padding lengths don't trigger growth.
	size := nonceSize + metadataSize + 2*aeadOverhead + 2*maxPaddingLen + int(meta.payloadLen)
	if wireBuf == nil || wireBuf.Cap() < size {
		wireBuf.Release()
		wireBuf = buf.NewSize(size)
	}
	dst := wireBuf.FreeBytes()[:0]

	// Encrypt metadata (emits 24-byte nonce on very first segment in this direction).
	var err error
	dst, err = u.sendCipher.seal(dst, plainMeta[:])
	if err != nil {
		return wireBuf, err
	}

	// Append padding 1.
	if len(pad1) > 0 {
		dst = append(dst, pad1...)
	}

	// Encrypt payload (and low-entropy encode body while preserving 16-byte tag).
	if len(plainPayload) > 0 {
		if useLE {
			sealedBuf := buf.NewSize(len(plainPayload) + aeadOverhead)
			sealedPayload, sealErr := u.sendCipher.seal(sealedBuf.Extend(0), plainPayload)
			if sealErr != nil {
				sealedBuf.Release()
				return wireBuf, sealErr
			}
			body := sealedPayload[:len(plainPayload)]
			tag := sealedPayload[len(plainPayload):]
			dst, err = encodeLowEntropy(dst, body, meta.lowEntropyMode, meta.lowEntropyMask, meta.lowEntropyRotation, u.lowEntropyPaddingBit)
			if err != nil {
				sealedBuf.Release()
				return wireBuf, err
			}
			dst = append(dst, tag...)
			sealedBuf.Release()
		} else {
			dst, err = u.sendCipher.seal(dst, plainPayload)
			if err != nil {
				return wireBuf, err
			}
		}
	}

	// Append padding 2.
	if len(pad2) > 0 {
		dst = append(dst, pad2...)
	}

	isFirstWrite := !u.firstWriteDone
	u.firstWriteDone = true

	if err := u.pattern.TCPFragment.write(u.conn, dst, isFirstWrite, isSession); err != nil {
		return wireBuf, err
	}
	u.outBytes.Add(int64(len(dst)))
	u.touchActivity()
	return wireBuf, nil
}
