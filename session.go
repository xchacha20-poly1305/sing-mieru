package mieru

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

type sessionState uint8

const (
	sessionStateAttached sessionState = iota + 1
	sessionStateEstablished
	sessionStateClosed

	maxSessionRecvBytes = 16 << 20 // 16 MiB receive buffer budget per logical session
)

var (
	_ net.Conn        = (*Session)(nil)
	_ N.ExtendedConn  = (*Session)(nil)
	_ N.ReadWaiter    = (*Session)(nil)
	_ N.ReaderWithMTU = (*Session)(nil)
	_ N.WriterWithMTU = (*Session)(nil)
	_ N.CloseNotifier = (*Session)(nil)
)

type Session struct {
	underlay  *tcpUnderlay
	sessionID uint32
	isClient  bool

	writeAccess        sync.Mutex
	access             sync.Mutex
	state              sessionState
	openSent           bool
	nextSendSeq        uint32
	nextRecvSeq        uint32
	localClosing       bool
	remoteClosed       bool
	closeSegQueued     bool
	terminal           bool
	terminalErr        error
	closeCallbacks     []func()
	recvQueue          []*buf.Buffer
	recvBytes          int
	sendQueue          []wireSegment
	closedCh           chan struct{}
	readNotify         chan struct{}
	writeNotify        chan struct{}
	recvSpaceNotify    chan struct{}
	readDeadline       pipe.Deadline
	writeDeadline      pipe.Deadline
	readWaitOptions    N.ReadWaitOptions
	peerUsedLowEntropy atomic.Bool
}

func newSession(underlay *tcpUnderlay, sessionID uint32, isClient bool) *Session {
	return &Session{
		underlay:        underlay,
		sessionID:       sessionID,
		isClient:        isClient,
		state:           sessionStateAttached,
		closedCh:        make(chan struct{}),
		readNotify:      make(chan struct{}, 1),
		writeNotify:     make(chan struct{}, 1),
		recvSpaceNotify: make(chan struct{}, 1),
		readDeadline:    pipe.MakeDeadline(),
		writeDeadline:   pipe.MakeDeadline(),
	}
}

func notifyChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Session) SessionID() uint32 {
	return s.sessionID
}

func (s *Session) LocalAddr() net.Addr {
	return s.underlay.conn.LocalAddr()
}

func (s *Session) RemoteAddr() net.Addr {
	return s.underlay.conn.RemoteAddr()
}

func (s *Session) SetDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	s.writeDeadline.Set(t)
	return nil
}

func (s *Session) SetReadDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	return nil
}

func (s *Session) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Set(t)
	return nil
}

func (s *Session) ReaderMTU() int {
	return maxTCPFragmentLen
}

func (s *Session) WriterMTU() int {
	if s.shouldUseLowEntropyOut() {
		return s.underlay.pattern.LowEntropy.Mode.maxTCPFragmentLen()
	}
	return maxTCPFragmentLen
}

func (s *Session) shouldUseLowEntropyOut() bool {
	if s.underlay.pattern.LowEntropy.Mode == LowEntropyModeOff {
		return false
	}
	if s.isClient {
		return true
	}
	return s.peerUsedLowEntropy.Load()
}

func (s *Session) markPeerUsedLowEntropy() {
	s.peerUsedLowEntropy.Store(true)
}

func (s *Session) isClosed() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.state == sessionStateClosed || s.terminal
}

func (s *Session) canSweep() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.state == sessionStateClosed && len(s.sendQueue) == 0
}

// NotifyClose registers callback to run once when the logical session reaches
// its terminal closed state. If already closed, callback runs immediately.
func (s *Session) NotifyClose(callback func()) {
	if callback == nil {
		return
	}
	s.access.Lock()
	if s.terminal {
		s.access.Unlock()
		callback()
		return
	}
	s.closeCallbacks = append(s.closeCallbacks, callback)
	s.access.Unlock()
}

func (s *Session) finishTerminalLocked(err error) []func() {
	if s.terminal {
		return nil
	}
	s.terminal = true
	if s.terminalErr == nil {
		s.terminalErr = err
	}
	callbacks := s.closeCallbacks
	s.closeCallbacks = nil
	close(s.closedCh)
	notifyChan(s.readNotify)
	notifyChan(s.writeNotify)
	notifyChan(s.recvSpaceNotify)
	return callbacks
}

func invokeCallbacks(callbacks []func()) {
	for _, callback := range callbacks {
		callback()
	}
}

func (s *Session) currentWindowSizeLocked() uint16 {
	rem := recvQueueCapacity - len(s.recvQueue)
	if rem <= 0 || s.recvBytes >= maxSessionRecvBytes {
		return 0
	}
	if rem > 65535 {
		return 65535
	}
	return uint16(rem)
}

func (s *Session) canAcceptRecvLocked(payloadLen int) bool {
	if len(s.recvQueue) >= recvQueueCapacity {
		return false
	}
	if len(s.recvQueue) > 0 && s.recvBytes+payloadLen > maxSessionRecvBytes {
		return false
	}
	return true
}

func (s *Session) pushRecvLocked(payload *buf.Buffer) {
	s.recvQueue = append(s.recvQueue, payload)
	s.recvBytes += payload.Len()
	notifyChan(s.readNotify)
}

func (s *Session) handleOpenSessionRequest(meta segmentMeta, payload *buf.Buffer) {
	s.access.Lock()
	if s.state == sessionStateClosed || s.localClosing {
		s.access.Unlock()
		if payload != nil {
			payload.Release()
		}
		return
	}
	s.state = sessionStateEstablished
	s.nextRecvSeq = meta.seq + 1
	if payload != nil && payload.Len() > 0 {
		s.pushRecvLocked(payload)
	} else if payload != nil {
		payload.Release()
	}
	// Server immediately queues openSessionResponse (seq = 0, status = OK, payload = 0).
	respSeq := s.nextSendSeq
	s.nextSendSeq++
	s.openSent = true
	s.sendQueue = append(s.sendQueue, wireSegment{
		meta: segmentMeta{
			protocol:   protoOpenSessionResponse,
			sessionID:  s.sessionID,
			seq:        respSeq,
			statusCode: statusOK,
		},
	})
	s.access.Unlock()
	s.underlay.signalWrite()
}

func (s *Session) handleOpenSessionResponse(meta segmentMeta, payload *buf.Buffer) {
	for {
		s.access.Lock()
		if s.localClosing || s.remoteClosed {
			s.access.Unlock()
			if payload != nil {
				payload.Release()
			}
			return
		}
		if s.state == sessionStateAttached {
			s.state = sessionStateEstablished
		}
		if meta.seq < s.nextRecvSeq {
			s.access.Unlock()
			if payload != nil {
				payload.Release()
			}
			return
		}
		if payload == nil || payload.Len() == 0 {
			s.nextRecvSeq = meta.seq + 1
			s.access.Unlock()
			if payload != nil {
				payload.Release()
			}
			return
		}
		if s.canAcceptRecvLocked(payload.Len()) {
			s.nextRecvSeq = meta.seq + 1
			s.pushRecvLocked(payload)
			s.access.Unlock()
			return
		}
		s.access.Unlock()

		select {
		case <-s.recvSpaceNotify:
		case <-s.closedCh:
			payload.Release()
			return
		case <-s.underlay.closedCh:
			payload.Release()
			return
		}
	}
}

func (s *Session) handleDataSegment(meta segmentMeta, payload *buf.Buffer) {
	for {
		s.access.Lock()
		if s.localClosing || s.remoteClosed {
			s.access.Unlock()
			if payload != nil {
				payload.Release()
			}
			return
		}
		if s.isClient && s.state == sessionStateAttached {
			s.state = sessionStateEstablished
		}
		if meta.seq < s.nextRecvSeq {
			s.access.Unlock()
			if payload != nil {
				payload.Release()
			}
			return
		}
		if payload == nil || payload.Len() == 0 {
			s.nextRecvSeq = meta.seq + 1
			s.access.Unlock()
			if payload != nil {
				payload.Release()
			}
			return
		}
		if s.canAcceptRecvLocked(payload.Len()) {
			s.nextRecvSeq = meta.seq + 1
			s.pushRecvLocked(payload)
			s.access.Unlock()
			return
		}
		s.access.Unlock()

		select {
		case <-s.recvSpaceNotify:
		case <-s.closedCh:
			payload.Release()
			return
		case <-s.underlay.closedCh:
			payload.Release()
			return
		}
	}
}

func (s *Session) handleCloseSessionRequest(meta segmentMeta) {
	s.access.Lock()
	s.remoteClosed = true
	s.state = sessionStateClosed
	respSeq := s.nextSendSeq
	s.nextSendSeq++
	closeErr := io.EOF
	if meta.statusCode == statusQuotaExhausted {
		closeErr = ErrQuotaExhausted
	}
	for i := range s.sendQueue {
		s.sendQueue[i].release()
	}
	s.sendQueue = nil
	callbacks := s.finishTerminalLocked(closeErr)
	s.access.Unlock()

	s.underlay.enqueueControl(wireSegment{
		meta: segmentMeta{
			protocol:   protoCloseSessionResponse,
			sessionID:  s.sessionID,
			seq:        respSeq,
			statusCode: statusOK,
		},
	})
	invokeCallbacks(callbacks)
}

func (s *Session) handleCloseSessionResponse(_ segmentMeta) {
	s.access.Lock()
	s.remoteClosed = true
	s.state = sessionStateClosed
	callbacks := s.finishTerminalLocked(io.EOF)
	s.access.Unlock()
	invokeCallbacks(callbacks)
}

func (s *Session) abortFromUnderlay(err error) {
	s.access.Lock()
	s.remoteClosed = true
	s.state = sessionStateClosed
	for i := range s.sendQueue {
		s.sendQueue[i].release()
	}
	s.sendQueue = nil
	callbacks := s.finishTerminalLocked(err)
	s.access.Unlock()
	invokeCallbacks(callbacks)
}

func (s *Session) popOutboundSegment() (wireSegment, bool) {
	s.access.Lock()
	if len(s.sendQueue) == 0 {
		s.access.Unlock()
		return wireSegment{}, false
	}
	seg := s.sendQueue[0]
	copy(s.sendQueue, s.sendQueue[1:])
	s.sendQueue[len(s.sendQueue)-1] = wireSegment{}
	s.sendQueue = s.sendQueue[:len(s.sendQueue)-1]
	if isDataProtocol(seg.meta.protocol) {
		seg.meta.windowSize = s.currentWindowSizeLocked()
	}
	notifyChan(s.writeNotify)
	s.access.Unlock()
	return seg, true
}

func (s *Session) afterSegmentWritten(meta segmentMeta) {
	if meta.protocol != protoCloseSessionRequest {
		return
	}
	s.access.Lock()
	s.state = sessionStateClosed
	callbacks := s.finishTerminalLocked(net.ErrClosed)
	s.access.Unlock()
	invokeCallbacks(callbacks)
}

// Close gracefully closes the session by queuing closeSessionRequest behind
// pending outbound data (unless the client never sent openSessionRequest),
// waking all concurrent readers/writers, and running NotifyClose callbacks.
func (s *Session) Close() error {
	s.access.Lock()
	if s.localClosing {
		s.access.Unlock()
		return nil
	}
	s.localClosing = true
	for _, b := range s.recvQueue {
		b.Release()
	}
	s.recvQueue = nil
	s.recvBytes = 0

	needSignal := false
	if s.isClient && !s.openSent {
		s.state = sessionStateClosed
	} else if !s.remoteClosed && !s.closeSegQueued && !s.underlay.isClosed() {
		seq := s.nextSendSeq
		s.nextSendSeq++
		s.closeSegQueued = true
		s.sendQueue = append(s.sendQueue, wireSegment{
			meta: segmentMeta{
				protocol:   protoCloseSessionRequest,
				sessionID:  s.sessionID,
				seq:        seq,
				statusCode: statusOK,
			},
		})
		needSignal = true
	} else {
		s.state = sessionStateClosed
	}

	callbacks := s.finishTerminalLocked(net.ErrClosed)
	s.access.Unlock()

	if needSignal {
		s.underlay.signalWrite()
	}
	invokeCallbacks(callbacks)
	return nil
}

func (s *Session) popReadLocked() (*buf.Buffer, error) {
	if len(s.recvQueue) > 0 {
		return s.recvQueue[0], nil
	}
	if s.localClosing {
		return nil, net.ErrClosed
	}
	if s.remoteClosed {
		if s.terminalErr != nil && s.terminalErr != io.EOF {
			return nil, s.terminalErr
		}
		return nil, io.EOF
	}
	return nil, nil
}

func (s *Session) detachHeadLocked() *buf.Buffer {
	head := s.recvQueue[0]
	copy(s.recvQueue, s.recvQueue[1:])
	s.recvQueue[len(s.recvQueue)-1] = nil
	s.recvQueue = s.recvQueue[:len(s.recvQueue)-1]
	notifyChan(s.recvSpaceNotify)
	if len(s.recvQueue) > 0 {
		notifyChan(s.readNotify)
	}
	return head
}

func (s *Session) consumeHeadLocked() {
	s.detachHeadLocked().Release()
}

func (s *Session) waitReadable() error {
	select {
	case <-s.readDeadline.Wait():
		return os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-s.readNotify:
		return nil
	case <-s.closedCh:
		return nil
	case <-s.readDeadline.Wait():
		return os.ErrDeadlineExceeded
	case <-s.underlay.closedCh:
		return nil
	}
}

func (s *Session) Read(p []byte) (int, error) {
	if len(p) == 0 {
		s.access.Lock()
		_, err := s.popReadLocked()
		s.access.Unlock()
		return 0, err
	}
	for {
		s.access.Lock()
		head, err := s.popReadLocked()
		if err != nil {
			s.access.Unlock()
			return 0, err
		}
		if head != nil {
			n, _ := head.Read(p)
			s.recvBytes -= n
			if head.IsEmpty() {
				s.consumeHeadLocked()
			} else {
				// Wake any other waiting reader while buffered data remains.
				notifyChan(s.readNotify)
			}
			s.access.Unlock()
			return n, nil
		}
		s.access.Unlock()

		if err := s.waitReadable(); err != nil {
			return 0, err
		}
	}
}

func (s *Session) ReadBuffer(buffer *buf.Buffer) error {
	for {
		s.access.Lock()
		head, err := s.popReadLocked()
		if err != nil {
			s.access.Unlock()
			return err
		}
		if head != nil {
			n, _ := buffer.Write(head.Bytes())
			head.Advance(n)
			s.recvBytes -= n
			if head.IsEmpty() {
				s.consumeHeadLocked()
			} else {
				notifyChan(s.readNotify)
			}
			s.access.Unlock()
			return nil
		}
		s.access.Unlock()

		if err := s.waitReadable(); err != nil {
			return err
		}
	}
}

func (s *Session) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	s.access.Lock()
	s.readWaitOptions = options
	s.access.Unlock()
	return false
}

func (s *Session) WaitReadBuffer() (*buf.Buffer, error) {
	for {
		s.access.Lock()
		head, err := s.popReadLocked()
		if err != nil {
			s.access.Unlock()
			return nil, err
		}
		if head != nil {
			opts := s.readWaitOptions
			if opts.MTU == 0 || head.Len() <= opts.MTU {
				s.recvBytes -= head.Len()
				s.detachHeadLocked()
				s.access.Unlock()
				return opts.Copy(head), nil
			}
			out := opts.NewBuffer()
			n, _ := out.Write(head.Bytes())
			head.Advance(n)
			s.recvBytes -= n
			if head.IsEmpty() {
				s.consumeHeadLocked()
			} else {
				notifyChan(s.readNotify)
			}
			s.access.Unlock()
			opts.PostReturn(out)
			return out, nil
		}
		s.access.Unlock()

		if err := s.waitReadable(); err != nil {
			return nil, err
		}
	}
}

func (s *Session) Write(p []byte) (int, error) {
	if len(p) == 0 {
		s.access.Lock()
		closed := s.localClosing || s.remoteClosed || s.underlay.isClosed()
		s.access.Unlock()
		if closed {
			return 0, io.ErrClosedPipe
		}
		return 0, nil
	}
	return s.writeBytes(p)
}

func (s *Session) WriteBuffer(buffer *buf.Buffer) error {
	if buffer.IsEmpty() {
		buffer.Release()
		s.access.Lock()
		closed := s.localClosing || s.remoteClosed || s.underlay.isClosed()
		s.access.Unlock()
		if closed {
			return io.ErrClosedPipe
		}
		return nil
	}

	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()

	if s.isClient {
		s.access.Lock()
		needOpen := !s.openSent
		s.access.Unlock()
		if needOpen {
			if !s.shouldUseLowEntropyOut() && buffer.Len() <= maxSessionPayloadLen {
				return s.enqueueOne(wireSegment{
					meta: segmentMeta{
						protocol:   protoOpenSessionRequest,
						sessionID:  s.sessionID,
						statusCode: statusOK,
						payloadLen: uint16(buffer.Len()),
					},
					payload: buffer,
				})
			}
			if err := s.enqueueOne(wireSegment{
				meta: segmentMeta{
					protocol:   protoOpenSessionRequest,
					sessionID:  s.sessionID,
					statusCode: statusOK,
				},
			}); err != nil {
				buffer.Release()
				return err
			}
		}
	}

	if buffer.Len() <= s.WriterMTU() {
		dataProto := protoDataServerToClient
		if s.isClient {
			dataProto = protoDataClientToServer
		}
		return s.enqueueOne(wireSegment{
			meta: segmentMeta{
				protocol:   dataProto,
				sessionID:  s.sessionID,
				fragment:   0,
				payloadLen: uint16(buffer.Len()),
			},
			payload: buffer,
		})
	}

	defer buffer.Release()
	_, err := s.writeBytesLocked(buffer.Bytes())
	return err
}

// writeBytes fragments data incrementally into sendQueue and returns the exact
// number of application bytes accepted into the queue.
func (s *Session) writeBytes(data []byte) (int, error) {
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	return s.writeBytesLocked(data)
}

func (s *Session) writeBytesLocked(data []byte) (int, error) {
	const maxDataQueue = sendQueueCapacity - 1

	// Fast path: client's very first write piggybacks onto openSessionRequest
	// when low-entropy is disabled and len(data) <= 1024.
	if s.isClient {
		s.access.Lock()
		needOpen := !s.openSent
		s.access.Unlock()
		if needOpen && !s.shouldUseLowEntropyOut() && len(data) <= maxSessionPayloadLen {
			payload := buf.NewSize(len(data))
			_, _ = payload.Write(data)
			err := s.enqueueOne(wireSegment{
				meta: segmentMeta{
					protocol:   protoOpenSessionRequest,
					sessionID:  s.sessionID,
					statusCode: statusOK,
					payloadLen: uint16(len(data)),
				},
				payload: payload,
			})
			if err != nil {
				return 0, err
			}
			return len(data), nil
		}
	}

	if s.isClient {
		s.access.Lock()
		needOpen := !s.openSent
		s.access.Unlock()
		if needOpen {
			err := s.enqueueOne(wireSegment{
				meta: segmentMeta{
					protocol:   protoOpenSessionRequest,
					sessionID:  s.sessionID,
					statusCode: statusOK,
				},
			})
			if err != nil {
				return 0, err
			}
		}
	}

	maxFrag := s.WriterMTU()
	numFrags := (len(data) + maxFrag - 1) / maxFrag
	dataProto := protoDataServerToClient
	if s.isClient {
		dataProto = protoDataClientToServer
	}

	written := 0
	for fragIdx := 0; fragIdx < numFrags; {
		select {
		case <-s.writeDeadline.Wait():
			return written, os.ErrDeadlineExceeded
		default:
		}

		s.access.Lock()
		if s.localClosing || s.remoteClosed || s.underlay.isClosed() {
			s.access.Unlock()
			return written, io.ErrClosedPipe
		}
		avail := maxDataQueue - len(s.sendQueue)
		if avail > 0 {
			take := min(avail, numFrags-fragIdx)
			for k := range take {
				i := fragIdx + k
				start := i * maxFrag
				end := min(start+maxFrag, len(data))
				chunk := data[start:end]
				payload := buf.NewSize(len(chunk))
				_, _ = payload.Write(chunk)
				fragCountdown := min(numFrags-1-i, 255)
				seq := s.nextSendSeq
				s.nextSendSeq++
				s.sendQueue = append(s.sendQueue, wireSegment{
					meta: segmentMeta{
						protocol:   dataProto,
						sessionID:  s.sessionID,
						seq:        seq,
						fragment:   uint8(fragCountdown),
						payloadLen: uint16(len(chunk)),
					},
					payload: payload,
				})
				written += len(chunk)
			}
			fragIdx += take
			s.access.Unlock()
			s.underlay.signalWrite()
			continue
		}
		s.access.Unlock()

		select {
		case <-s.writeNotify:
		case <-s.closedCh:
			return written, io.ErrClosedPipe
		case <-s.writeDeadline.Wait():
			return written, os.ErrDeadlineExceeded
		case <-s.underlay.closedCh:
			return written, io.ErrClosedPipe
		}
	}
	return written, nil
}

func (s *Session) enqueueOne(seg wireSegment) error {
	const maxDataQueue = sendQueueCapacity - 1
	for {
		select {
		case <-s.writeDeadline.Wait():
			seg.release()
			return os.ErrDeadlineExceeded
		default:
		}

		s.access.Lock()
		if s.localClosing || s.remoteClosed || s.underlay.isClosed() {
			s.access.Unlock()
			seg.release()
			return io.ErrClosedPipe
		}
		if len(s.sendQueue) < maxDataQueue {
			seg.meta.seq = s.nextSendSeq
			s.nextSendSeq++
			if seg.meta.protocol == protoOpenSessionRequest {
				s.openSent = true
			}
			s.sendQueue = append(s.sendQueue, seg)
			s.access.Unlock()
			s.underlay.signalWrite()
			return nil
		}
		s.access.Unlock()

		select {
		case <-s.writeNotify:
		case <-s.closedCh:
			seg.release()
			return io.ErrClosedPipe
		case <-s.writeDeadline.Wait():
			seg.release()
			return os.ErrDeadlineExceeded
		case <-s.underlay.closedCh:
			seg.release()
			return io.ErrClosedPipe
		}
	}
}
