package mieru

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/varbin"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

const (
	udpFrameMarkerStart byte = 0x00
	udpFrameMarkerEnd   byte = 0xff
	udpFrameHeaderLen        = 3                             // marker1 (1) + uint16_be length (2)
	udpFrameTrailerLen       = 1                             // marker2 (1)
	socksUDPPrefixLen        = 3                             // RSV (2) + FRAG (1)
	minSocksUDPInnerLen      = socksUDPPrefixLen + 1 + 1 + 2 // RSV(2)+FRAG(1)+ATYP(1)+minAddr(1)+PORT(2)
)

var ErrInvalidUDPFrame = E.New("mieru: invalid udp associate frame")

var (
	_ N.NetPacketConn    = (*PacketConn)(nil)
	_ N.PacketReadWaiter = (*PacketConn)(nil)
	_ N.FrontHeadroom    = (*PacketConn)(nil)
	_ N.RearHeadroom     = (*PacketConn)(nil)
	_ N.ReaderOverhead   = (*PacketConn)(nil)
	_ N.EarlyWriter      = (*PacketConn)(nil)
	_ N.EarlyReader      = (*PacketConn)(nil)
	_ N.CloseNotifier    = (*PacketConn)(nil)
)

func netAddrForSocksaddr(addr M.Socksaddr) net.Addr {
	if addr.IsDomain() {
		return addr
	}
	return addr.UDPAddr()
}

// PacketConn implements Mieru's UDP Associate over stream encapsulation:
//
//	0x00 | uint16_be(innerLen) | 0x00 0x00 0x00 | ATYP | ADDR | PORT | DATA | 0xff
//
// It preserves per-packet M.Socksaddr (IPv4, IPv6, FQDN) and zero-length datagrams.
type PacketConn struct {
	session *Session
	reader  io.Reader
	cache   *bufio.CachedReader

	// Client 0-RTT early handshake state (unused when already handshaked).
	earlyDest         M.Socksaddr
	writeDone         atomic.Bool
	readDone          atomic.Bool
	writeHandshakeErr error
	readHandshakeErr  error

	// Protected by readMu. A deadline can interrupt either part of a frame.
	frameHeader     [udpFrameHeaderLen]byte
	headerRead      int
	partialBody     []byte
	readMu          sync.Mutex
	writeMu         sync.Mutex
	readWaitOptions common.TypedValue[N.ReadWaitOptions]
}

func newPacketConn(session *Session, cached *buf.Buffer, early bool, earlyDest M.Socksaddr) *PacketConn {
	packetConn := &PacketConn{
		session:   session,
		earlyDest: earlyDest,
	}
	if cached != nil && !cached.IsEmpty() {
		packetConn.cache = bufio.NewCachedReader(session, cached)
		packetConn.reader = packetConn.cache
	} else {
		if cached != nil {
			cached.Release()
		}
		packetConn.reader = session
	}
	if !early {
		packetConn.writeDone.Store(true)
		packetConn.readDone.Store(true)
	}
	return packetConn
}

func (c *PacketConn) NeedHandshakeForWrite() bool {
	return !c.writeDone.Load()
}

func (c *PacketConn) NeedHandshakeForRead() bool {
	return !c.readDone.Load()
}

func (c *PacketConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *PacketConn) FrontHeadroom() int {
	return udpFrameHeaderLen + socksUDPPrefixLen + M.MaxSocksaddrLength
}

func (c *PacketConn) RearHeadroom() int {
	return udpFrameTrailerLen
}

func (c *PacketConn) ReaderOverhead() int {
	return udpFrameHeaderLen + socksUDPPrefixLen + M.MaxSocksaddrLength + udpFrameTrailerLen
}

func (c *PacketConn) LocalAddr() net.Addr {
	return c.session.LocalAddr()
}

func (c *PacketConn) SetDeadline(t time.Time) error {
	return c.session.SetDeadline(t)
}

func (c *PacketConn) SetReadDeadline(t time.Time) error {
	return c.session.SetReadDeadline(t)
}

func (c *PacketConn) SetWriteDeadline(t time.Time) error {
	return c.session.SetWriteDeadline(t)
}

func (c *PacketConn) NotifyClose(onClose func()) {
	c.session.NotifyClose(onClose)
}

func (c *PacketConn) Upstream() any {
	return c.session
}

func (c *PacketConn) ReaderReplaceable() bool {
	return false
}

func (c *PacketConn) WriterReplaceable() bool {
	return false
}

// Close unblocks any in-flight reads/writes by closing the session first, then
// releases any cached unread stream buffer.
func (c *PacketConn) Close() error {
	err := c.session.Close()
	if c.cache != nil {
		_ = c.cache.Close()
	}
	return err
}

func (c *PacketConn) ensureEarlyRequestSentLocked() ([]byte, error) {
	if c.writeHandshakeErr != nil {
		return nil, c.writeHandshakeErr
	}
	if c.writeDone.Load() {
		return nil, nil
	}
	reqBuf, err := encodeSocks5Request(socks5.CommandUDPAssociate, c.earlyDest, nil)
	if err != nil {
		c.writeHandshakeErr = err
		_ = c.session.Close()
		return nil, err
	}
	raw := bytes.Clone(reqBuf.Bytes())
	reqBuf.Release()
	return raw, nil
}

func (c *PacketConn) ensureEarlyResponseReadLocked() error {
	if c.readDone.Load() {
		return nil
	}
	if c.readHandshakeErr != nil {
		return c.readHandshakeErr
	}
	if !c.writeDone.Load() {
		c.writeMu.Lock()
		if c.writeHandshakeErr != nil {
			err := c.writeHandshakeErr
			c.writeMu.Unlock()
			c.readHandshakeErr = err
			return err
		}
		if !c.writeDone.Load() {
			reqBuf, err := encodeSocks5Request(socks5.CommandUDPAssociate, c.earlyDest, nil)
			if err != nil {
				c.writeHandshakeErr = err
				c.writeMu.Unlock()
				c.readHandshakeErr = err
				_ = c.session.Close()
				return err
			}
			err = c.session.WriteBuffer(reqBuf)
			if err != nil {
				c.writeHandshakeErr = err
				c.writeMu.Unlock()
				c.readHandshakeErr = err
				_ = c.session.Close()
				return err
			}
			c.writeDone.Store(true)
		}
		c.writeMu.Unlock()
	}
	resp, err := socks5.ReadResponse(varbin.StubReader(c.reader))
	if err != nil {
		c.readHandshakeErr = err
		_ = c.session.Close()
		return err
	}
	if resp.ReplyCode != socks5.ReplyCodeSuccess {
		err = E.New("mieru: socks5 udp associate rejected, code=", resp.ReplyCode)
		c.readHandshakeErr = err
		_ = c.session.Close()
		return err
	}
	c.readDone.Store(true)
	return nil
}

func encodeUDPFrameInto(dst *buf.Buffer, destination M.Socksaddr, payload []byte) error {
	addrLen := M.SocksaddrSerializer.AddrPortLen(destination)
	innerLen := socksUDPPrefixLen + addrLen + len(payload)
	if innerLen > math.MaxUint16 {
		return E.Cause(ErrInvalidUDPFrame, "datagram exceeds 65535 bytes")
	}
	common.Must(
		dst.WriteByte(udpFrameMarkerStart),
		binary.Write(dst, binary.BigEndian, uint16(innerLen)),
		dst.WriteZeroN(socksUDPPrefixLen),
	)
	if err := M.SocksaddrSerializer.WriteAddrPort(dst, destination); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := dst.Write(payload); err != nil {
			return err
		}
	}
	return dst.WriteByte(udpFrameMarkerEnd)
}

func (c *PacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeHandshakeErr != nil {
		buffer.Release()
		return c.writeHandshakeErr
	}

	addrLen := M.SocksaddrSerializer.AddrPortLen(destination)
	headerLen := udpFrameHeaderLen + socksUDPPrefixLen + addrLen
	innerLen := socksUDPPrefixLen + addrLen + buffer.Len()
	if innerLen > math.MaxUint16 {
		buffer.Release()
		return E.Cause(ErrInvalidUDPFrame, "datagram exceeds 65535 bytes")
	}

	// Early 0-RTT: combine SOCKS5 UDP ASSOCIATE request + first framed datagram in one write.
	if !c.writeDone.Load() {
		defer buffer.Release()
		reqPrefix, err := c.ensureEarlyRequestSentLocked()
		if err != nil {
			return err
		}
		out := buf.NewSize(len(reqPrefix) + headerLen + buffer.Len() + udpFrameTrailerLen)
		_, _ = out.Write(reqPrefix)
		if err := encodeUDPFrameInto(out, destination, buffer.Bytes()); err != nil {
			out.Release()
			c.writeHandshakeErr = err
			_ = c.session.Close()
			return err
		}
		if err := c.session.WriteBuffer(out); err != nil {
			c.writeHandshakeErr = err
			_ = c.session.Close()
			return err
		}
		c.writeDone.Store(true)
		return nil
	}

	// Fast path: encode frame header and trailing 0xff in-place when caller reserved headroom.
	if buffer.Start() >= headerLen && buffer.FreeLen() >= udpFrameTrailerLen {
		header := buf.With(buffer.ExtendHeader(headerLen))
		common.Must(
			header.WriteByte(udpFrameMarkerStart),
			binary.Write(header, binary.BigEndian, uint16(innerLen)),
			header.WriteZeroN(socksUDPPrefixLen),
		)
		if err := M.SocksaddrSerializer.WriteAddrPort(header, destination); err != nil {
			buffer.Release()
			return err
		}
		if err := buffer.WriteByte(udpFrameMarkerEnd); err != nil {
			buffer.Release()
			return err
		}
		return c.session.WriteBuffer(buffer)
	}

	// Fallback when caller did not reserve front/rear headroom.
	out := buf.NewSize(headerLen + buffer.Len() + udpFrameTrailerLen)
	err := encodeUDPFrameInto(out, destination, buffer.Bytes())
	buffer.Release()
	if err != nil {
		out.Release()
		return err
	}
	return c.session.WriteBuffer(out)
}

func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsValid() {
		return 0, E.Cause(ErrInvalidUDPFrame, "invalid destination address")
	}
	headerLen := udpFrameHeaderLen + socksUDPPrefixLen + M.SocksaddrSerializer.AddrPortLen(destination)
	b := buf.NewSize(headerLen + len(p) + udpFrameTrailerLen)
	b.Resize(headerLen, 0)
	_, _ = b.Write(p)
	if err := c.WritePacket(b, destination); err != nil {
		return 0, err
	}
	return len(p), nil
}

// readRawFrameLocked reads and validates one framed UDP datagram from the
// stream, returning the decoded destination and an owned *buf.Buffer containing
// the exact payload bytes (possibly 0 bytes).
func (c *PacketConn) readRawFrameLocked() (*buf.Buffer, M.Socksaddr, error) {
	if err := c.ensureEarlyResponseReadLocked(); err != nil {
		return nil, M.Socksaddr{}, err
	}

	if c.headerRead < udpFrameHeaderLen {
		n, err := io.ReadFull(c.reader, c.frameHeader[c.headerRead:])
		c.headerRead += n
		if err != nil {
			return nil, M.Socksaddr{}, err
		}
	}
	innerLen := int(binary.BigEndian.Uint16(c.frameHeader[1:]))
	if c.frameHeader[0] != udpFrameMarkerStart {
		c.headerRead = 0
		return nil, M.Socksaddr{}, E.Cause(ErrInvalidUDPFrame, "unexpected start marker ", c.frameHeader[0])
	}
	if innerLen < minSocksUDPInnerLen {
		c.headerRead = 0
		return nil, M.Socksaddr{}, E.Cause(ErrInvalidUDPFrame, "inner packet too short: ", innerLen)
	}

	size := innerLen + udpFrameTrailerLen
	frameBuf := buf.NewSize(size)
	if len(c.partialBody) > 0 {
		_, _ = frameBuf.Write(c.partialBody)
	}
	if _, err := frameBuf.ReadFullFrom(c.reader, size-frameBuf.Len()); err != nil {
		// Only copy on interrupted reads; don't retain a pooled buffer across calls.
		c.partialBody = append(c.partialBody[:0], frameBuf.Bytes()...)
		frameBuf.Release()
		return nil, M.Socksaddr{}, err
	}
	c.partialBody = nil
	c.headerRead = 0
	raw := frameBuf.Bytes()
	if raw[innerLen] != udpFrameMarkerEnd {
		marker := raw[innerLen]
		frameBuf.Release()
		return nil, M.Socksaddr{}, E.Cause(ErrInvalidUDPFrame, "unexpected end marker ", marker)
	}
	inner := raw[:innerLen]
	if inner[0] != 0x00 || inner[1] != 0x00 {
		frameBuf.Release()
		return nil, M.Socksaddr{}, E.Cause(ErrInvalidUDPFrame, "non-zero socks5 udp RSV")
	}
	if inner[2] != 0x00 {
		frameBuf.Release()
		return nil, M.Socksaddr{}, E.Cause(ErrInvalidUDPFrame, "socks5 udp fragmentation unsupported")
	}

	reader := bytes.NewReader(inner[socksUDPPrefixLen:])
	destination, err := M.SocksaddrSerializer.ReadAddrPort(reader)
	if err != nil {
		frameBuf.Release()
		return nil, M.Socksaddr{}, E.Cause(ErrInvalidUDPFrame, "parse socks5 udp address: ", err)
	}
	addrBytes := len(inner[socksUDPPrefixLen:]) - reader.Len()
	// Slice frameBuf in-place to the exact payload range (length may be 0).
	frameBuf.Advance(socksUDPPrefixLen + addrBytes)
	frameBuf.Truncate(innerLen - (socksUDPPrefixLen + addrBytes))
	return frameBuf, destination, nil
}

// readPacketAlloc reads one framed UDP datagram into a freshly sized buffer
// (supporting payloads up to the full 65535-byte wire frame limit).
func (c *PacketConn) readPacketAlloc() (*buf.Buffer, M.Socksaddr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.readRawFrameLocked()
}

func (c *PacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	payload, destination, err := c.readRawFrameLocked()
	if err != nil {
		return M.Socksaddr{}, err
	}
	defer payload.Release()
	if payload.Len() > buffer.FreeLen() {
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	if !payload.IsEmpty() {
		_, _ = buffer.Write(payload.Bytes())
	}
	return destination, nil
}

func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	payload, destination, err := c.readRawFrameLocked()
	if err != nil {
		return 0, nil, err
	}
	defer payload.Release()
	if payload.Len() > len(p) {
		return 0, nil, io.ErrShortBuffer
	}
	n := copy(p, payload.Bytes())
	return n, netAddrForSocksaddr(destination), nil
}

func (c *PacketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions.Store(options)
	return false
}

func (c *PacketConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	payload, destination, err := c.readRawFrameLocked()
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	opts := c.readWaitOptions.Load()
	return opts.Copy(payload), destination, nil
}

var (
	_ N.NetPacketConn      = (*firstPacketConn)(nil)
	_ N.CachedPacketReader = (*firstPacketConn)(nil)
	_ N.PacketReadWaiter   = (*firstPacketConn)(nil)
	_ N.ReaderWithUpstream = (*firstPacketConn)(nil)
	_ N.WriterWithUpstream = (*firstPacketConn)(nil)
	_ N.CloseNotifier      = (*firstPacketConn)(nil)
	_ common.WithUpstream  = (*firstPacketConn)(nil)
)

// firstPacketConn preserves a single pre-read first UDP datagram (including
// zero-length datagrams and datagrams larger than buf.UDPBufferSize) on top of
// *PacketConn. Retained instead of bufio.CachedPacketConn because sing's
// bufio.CachedPacketConn does not implement CreateReadWaiter/PacketReadWaiter
// (needed when wrapped by canceler.NewPacketConn) or N.NetPacketConn, and its
// ReadPacket silently truncates when a cached datagram exceeds buffer.FreeLen.
type firstPacketConn struct {
	packetConn *PacketConn

	access      sync.Mutex
	cached      *buf.Buffer
	destination M.Socksaddr
	hasCached   atomic.Bool
}

func newFirstPacketConn(pc *PacketConn, first *buf.Buffer, destination M.Socksaddr) *firstPacketConn {
	f := &firstPacketConn{
		packetConn:  pc,
		cached:      first,
		destination: destination,
	}
	if first != nil {
		f.hasCached.Store(true)
	}
	return f
}

func (c *firstPacketConn) Upstream() any {
	return c.packetConn
}

func (c *firstPacketConn) ReaderReplaceable() bool {
	return !c.hasCached.Load()
}

func (c *firstPacketConn) WriterReplaceable() bool {
	return true
}

func (c *firstPacketConn) LocalAddr() net.Addr {
	return c.packetConn.LocalAddr()
}

func (c *firstPacketConn) SetDeadline(t time.Time) error {
	return c.packetConn.SetDeadline(t)
}

func (c *firstPacketConn) SetReadDeadline(t time.Time) error {
	return c.packetConn.SetReadDeadline(t)
}

func (c *firstPacketConn) SetWriteDeadline(t time.Time) error {
	return c.packetConn.SetWriteDeadline(t)
}

func (c *firstPacketConn) NotifyClose(onClose func()) {
	c.packetConn.NotifyClose(onClose)
}

func (c *firstPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return c.packetConn.WritePacket(buffer, destination)
}

func (c *firstPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.packetConn.WriteTo(p, addr)
}

func (c *firstPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	return c.packetConn.InitializeReadWaiter(options)
}

func (c *firstPacketConn) takeCached() (*buf.Buffer, M.Socksaddr, bool) {
	if !c.hasCached.Load() {
		return nil, M.Socksaddr{}, false
	}
	c.access.Lock()
	b := c.cached
	dst := c.destination
	c.cached = nil
	c.hasCached.Store(false)
	c.access.Unlock()
	if b == nil {
		return nil, M.Socksaddr{}, false
	}
	return b, dst, true
}

func (c *firstPacketConn) ReadCachedPacket() *N.PacketBuffer {
	b, dst, loaded := c.takeCached()
	if !loaded {
		return nil
	}
	pkt := N.NewPacketBuffer()
	pkt.Buffer = b
	pkt.Destination = dst
	return pkt
}

func (c *firstPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if b, dst, loaded := c.takeCached(); loaded {
		defer b.Release()
		if b.Len() > buffer.FreeLen() {
			return M.Socksaddr{}, io.ErrShortBuffer
		}
		if !b.IsEmpty() {
			_, _ = buffer.Write(b.Bytes())
		}
		return dst, nil
	}
	return c.packetConn.ReadPacket(buffer)
}

func (c *firstPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if b, dst, loaded := c.takeCached(); loaded {
		defer b.Release()
		if b.Len() > len(p) {
			return 0, nil, io.ErrShortBuffer
		}
		n := copy(p, b.Bytes())
		return n, netAddrForSocksaddr(dst), nil
	}
	return c.packetConn.ReadFrom(p)
}

func (c *firstPacketConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	if b, dst, loaded := c.takeCached(); loaded {
		opts := c.packetConn.readWaitOptions.Load()
		return opts.Copy(b), dst, nil
	}
	return c.packetConn.WaitReadPacket()
}

func (c *firstPacketConn) Close() error {
	if b, _, loaded := c.takeCached(); loaded {
		b.Release()
	}
	return c.packetConn.Close()
}
