package mieru

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/varbin"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

const socksHandshakeTimeout = 10 * time.Second

func socks5RequestLen(destination M.Socksaddr) int {
	return 3 + M.SocksaddrSerializer.AddrPortLen(destination)
}

func writeSocks5Request(buffer *buf.Buffer, cmd byte, destination M.Socksaddr) error {
	common.Must(
		buffer.WriteByte(socks5.Version),
		buffer.WriteByte(cmd),
		buffer.WriteZero(),
	)
	return M.SocksaddrSerializer.WriteAddrPort(buffer, destination)
}

func encodeSocks5Request(cmd byte, destination M.Socksaddr, extra []byte) (*buf.Buffer, error) {
	reqLen := socks5RequestLen(destination)
	buffer := buf.NewSize(reqLen + len(extra))
	if err := writeSocks5Request(buffer, cmd, destination); err != nil {
		buffer.Release()
		return nil, err
	}
	if len(extra) > 0 {
		if _, err := buffer.Write(extra); err != nil {
			buffer.Release()
			return nil, err
		}
	}
	return buffer, nil
}

func clientSocks5Handshake(session *Session, cmd byte, destination M.Socksaddr) (socks5.Response, error) {
	deadline := time.Now().Add(socksHandshakeTimeout)
	_ = session.SetDeadline(deadline)
	defer session.SetDeadline(time.Time{})

	reqBuf, err := encodeSocks5Request(cmd, destination, nil)
	if err != nil {
		return socks5.Response{}, err
	}
	if err := session.WriteBuffer(reqBuf); err != nil {
		return socks5.Response{}, err
	}
	resp, err := socks5.ReadResponse(varbin.StubReader(session))
	if err != nil {
		return socks5.Response{}, err
	}
	if resp.ReplyCode != socks5.ReplyCodeSuccess {
		return resp, E.New("mieru: socks5 request rejected, code=", resp.ReplyCode)
	}
	return resp, nil
}

var (
	_ net.Conn             = (*clientEarlyConn)(nil)
	_ N.ExtendedConn       = (*clientEarlyConn)(nil)
	_ N.FrontHeadroom      = (*clientEarlyConn)(nil)
	_ N.EarlyWriter        = (*clientEarlyConn)(nil)
	_ N.EarlyReader        = (*clientEarlyConn)(nil)
	_ N.ReaderWithUpstream = (*clientEarlyConn)(nil)
	_ N.WriterWithUpstream = (*clientEarlyConn)(nil)
	_ N.CloseNotifier      = (*clientEarlyConn)(nil)
	_ common.WithUpstream  = (*clientEarlyConn)(nil)
)

type clientEarlyConn struct {
	session     *Session
	destination M.Socksaddr

	writeAccess sync.Mutex
	writeErr    error
	readAccess  sync.Mutex
	readErr     error
	writeDone   atomic.Bool
	readDone    atomic.Bool
}

func newClientEarlyConn(session *Session, destination M.Socksaddr) *clientEarlyConn {
	return &clientEarlyConn{
		session:     session,
		destination: destination,
	}
}

func (c *clientEarlyConn) NeedHandshakeForWrite() bool {
	return !c.writeDone.Load()
}

func (c *clientEarlyConn) NeedHandshakeForRead() bool {
	return !c.readDone.Load()
}

func (c *clientEarlyConn) NeedAdditionalReadDeadline() bool {
	return !c.readDone.Load()
}

func (c *clientEarlyConn) FrontHeadroom() int {
	if c.writeDone.Load() {
		return 0
	}
	return socks5RequestLen(c.destination)
}

func (c *clientEarlyConn) WriterReplaceable() bool {
	return c.writeDone.Load()
}

func (c *clientEarlyConn) ReaderReplaceable() bool {
	return c.readDone.Load()
}

func (c *clientEarlyConn) Upstream() any {
	return c.session
}

func (c *clientEarlyConn) LocalAddr() net.Addr {
	return c.session.LocalAddr()
}

func (c *clientEarlyConn) RemoteAddr() net.Addr {
	return c.session.RemoteAddr()
}

func (c *clientEarlyConn) Close() error {
	return c.session.Close()
}

func (c *clientEarlyConn) NotifyClose(onClose func()) {
	c.session.NotifyClose(onClose)
}

func (c *clientEarlyConn) SetDeadline(t time.Time) error {
	return c.session.SetDeadline(t)
}

func (c *clientEarlyConn) SetReadDeadline(t time.Time) error {
	return c.session.SetReadDeadline(t)
}

func (c *clientEarlyConn) SetWriteDeadline(t time.Time) error {
	return c.session.SetWriteDeadline(t)
}

func (c *clientEarlyConn) sendRequestOnce(initialPayload []byte) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	if c.writeDone.Load() {
		if len(initialPayload) == 0 {
			return nil
		}
		_, err := c.session.Write(initialPayload)
		return err
	}
	reqBuf, err := encodeSocks5Request(socks5.CommandConnect, c.destination, initialPayload)
	if err != nil {
		c.writeErr = err
		_ = c.session.Close()
		return err
	}
	if err := c.session.WriteBuffer(reqBuf); err != nil {
		c.writeErr = err
		_ = c.session.Close()
		return err
	}
	c.writeDone.Store(true)
	return nil
}

func (c *clientEarlyConn) ensureResponseRead() error {
	if c.readDone.Load() {
		return nil
	}
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	if c.readErr != nil {
		return c.readErr
	}
	if c.readDone.Load() {
		return nil
	}
	if !c.writeDone.Load() {
		if err := c.sendRequestOnce(nil); err != nil {
			c.readErr = err
			return err
		}
	}
	resp, err := socks5.ReadResponse(varbin.StubReader(c.session))
	if err != nil {
		c.readErr = err
		_ = c.session.Close()
		return err
	}
	if resp.ReplyCode != socks5.ReplyCodeSuccess {
		err = E.New("mieru: socks5 request rejected, code=", resp.ReplyCode)
		c.readErr = err
		_ = c.session.Close()
		return err
	}
	c.readDone.Store(true)
	return nil
}

func (c *clientEarlyConn) sendRequestBufferOnce(buffer *buf.Buffer) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.writeErr != nil {
		buffer.Release()
		return c.writeErr
	}
	if c.writeDone.Load() {
		return c.session.WriteBuffer(buffer)
	}
	reqLen := socks5RequestLen(c.destination)
	if buffer.Start() >= reqLen {
		header := buf.With(buffer.ExtendHeader(reqLen))
		if err := writeSocks5Request(header, socks5.CommandConnect, c.destination); err != nil {
			buffer.Release()
			c.writeErr = err
			_ = c.session.Close()
			return err
		}
		if err := c.session.WriteBuffer(buffer); err != nil {
			c.writeErr = err
			_ = c.session.Close()
			return err
		}
		c.writeDone.Store(true)
		return nil
	}
	reqBuf, err := encodeSocks5Request(socks5.CommandConnect, c.destination, buffer.Bytes())
	buffer.Release()
	if err != nil {
		c.writeErr = err
		_ = c.session.Close()
		return err
	}
	if err := c.session.WriteBuffer(reqBuf); err != nil {
		c.writeErr = err
		_ = c.session.Close()
		return err
	}
	c.writeDone.Store(true)
	return nil
}

func (c *clientEarlyConn) Write(p []byte) (int, error) {
	if !c.writeDone.Load() {
		if err := c.sendRequestOnce(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.session.Write(p)
}

func (c *clientEarlyConn) WriteBuffer(buffer *buf.Buffer) error {
	if !c.writeDone.Load() {
		return c.sendRequestBufferOnce(buffer)
	}
	return c.session.WriteBuffer(buffer)
}

func (c *clientEarlyConn) Read(p []byte) (int, error) {
	if err := c.ensureResponseRead(); err != nil {
		return 0, err
	}
	return c.session.Read(p)
}

func (c *clientEarlyConn) ReadBuffer(buffer *buf.Buffer) error {
	if err := c.ensureResponseRead(); err != nil {
		return err
	}
	return c.session.ReadBuffer(buffer)
}

var (
	_ net.Conn               = (*serverLazyConn)(nil)
	_ N.ExtendedConn         = (*serverLazyConn)(nil)
	_ N.CachedReader         = (*serverLazyConn)(nil)
	_ N.ConnHandshakeSuccess = (*serverLazyConn)(nil)
	_ N.HandshakeSuccess     = (*serverLazyConn)(nil)
	_ N.HandshakeFailure     = (*serverLazyConn)(nil)
	_ N.EarlyReader          = (*serverLazyConn)(nil)
	_ N.EarlyWriter          = (*serverLazyConn)(nil)
	_ N.ReaderWithUpstream   = (*serverLazyConn)(nil)
	_ N.WriterWithUpstream   = (*serverLazyConn)(nil)
	_ N.CloseNotifier        = (*serverLazyConn)(nil)
	_ common.WithUpstream    = (*serverLazyConn)(nil)
)

// serverLazyConn wraps a server-side mieru Session after reading the method-less
// SOCKS5 CONNECT request. It preserves any pipelined client payload bytes and
// writes the SOCKS5 reply once upon ConnHandshakeSuccess, HandshakeFailure, or
// first I/O.
type serverLazyConn struct {
	session *Session

	access          sync.Mutex
	cached          *buf.Buffer
	replyAttempted  bool
	replyErr        error
	responseWritten atomic.Bool
	hasCached       atomic.Bool
}

func newServerLazyConn(session *Session, cached *buf.Buffer) *serverLazyConn {
	conn := &serverLazyConn{
		session: session,
		cached:  cached,
	}
	if cached != nil && !cached.IsEmpty() {
		conn.hasCached.Store(true)
	} else if cached != nil {
		cached.Release()
		conn.cached = nil
	}
	return conn
}

func (c *serverLazyConn) NeedHandshakeForWrite() bool {
	return !c.responseWritten.Load()
}

func (c *serverLazyConn) NeedHandshakeForRead() bool {
	return !c.responseWritten.Load() || c.hasCached.Load()
}

func (c *serverLazyConn) WriterReplaceable() bool {
	return c.responseWritten.Load()
}

func (c *serverLazyConn) ReaderReplaceable() bool {
	return c.responseWritten.Load() && !c.hasCached.Load()
}

func (c *serverLazyConn) Upstream() any {
	return c.session
}

func (c *serverLazyConn) LocalAddr() net.Addr {
	return c.session.LocalAddr()
}

func (c *serverLazyConn) RemoteAddr() net.Addr {
	return c.session.RemoteAddr()
}

func (c *serverLazyConn) NotifyClose(onClose func()) {
	c.session.NotifyClose(onClose)
}

func (c *serverLazyConn) SetDeadline(t time.Time) error {
	return c.session.SetDeadline(t)
}

func (c *serverLazyConn) SetReadDeadline(t time.Time) error {
	return c.session.SetReadDeadline(t)
}

func (c *serverLazyConn) SetWriteDeadline(t time.Time) error {
	return c.session.SetWriteDeadline(t)
}

func (c *serverLazyConn) writeReplyOnce(replyCode byte, bind M.Socksaddr) (bool, error) {
	if c.responseWritten.Load() {
		return false, nil
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.replyAttempted {
		return false, c.replyErr
	}
	c.replyAttempted = true
	err := socks5.WriteResponse(c.session, socks5.Response{
		ReplyCode: replyCode,
		Bind:      bind,
	})
	if err != nil {
		c.replyErr = err
		_ = c.session.Close()
		return true, err
	}
	c.responseWritten.Store(true)
	return true, nil
}

func (c *serverLazyConn) ConnHandshakeSuccess(conn net.Conn) error {
	var bind M.Socksaddr
	if conn != nil && conn.LocalAddr() != nil {
		bind = M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
	}
	_, err := c.writeReplyOnce(socks5.ReplyCodeSuccess, bind)
	return err
}

func (c *serverLazyConn) HandshakeSuccess() error {
	_, err := c.writeReplyOnce(socks5.ReplyCodeSuccess, M.Socksaddr{})
	return err
}

func (c *serverLazyConn) HandshakeFailure(err error) error {
	wrote, writeErr := c.writeReplyOnce(socks5.ReplyCodeForError(err), M.Socksaddr{})
	if !wrote {
		if writeErr != nil {
			return writeErr
		}
		return os.ErrInvalid
	}
	return writeErr
}

func (c *serverLazyConn) ReadCached() *buf.Buffer {
	c.access.Lock()
	b := c.cached
	c.cached = nil
	c.hasCached.Store(false)
	c.access.Unlock()
	return b
}

func (c *serverLazyConn) Read(p []byte) (int, error) {
	if c.hasCached.Load() {
		c.access.Lock()
		if c.cached != nil {
			n, err := c.cached.Read(p)
			if c.cached.IsEmpty() {
				c.cached.Release()
				c.cached = nil
				c.hasCached.Store(false)
			}
			c.access.Unlock()
			if err == nil && (n > 0 || len(p) == 0) {
				return n, nil
			}
		} else {
			c.hasCached.Store(false)
			c.access.Unlock()
		}
	}
	if !c.responseWritten.Load() {
		if err := c.HandshakeSuccess(); err != nil {
			return 0, err
		}
	}
	return c.session.Read(p)
}

func (c *serverLazyConn) ReadBuffer(buffer *buf.Buffer) error {
	if c.hasCached.Load() {
		c.access.Lock()
		if c.cached != nil {
			if buffer.FreeLen() == 0 {
				c.access.Unlock()
				return io.ErrShortBuffer
			}
			n, _ := buffer.Write(c.cached.Bytes())
			c.cached.Advance(n)
			if c.cached.IsEmpty() {
				c.cached.Release()
				c.cached = nil
				c.hasCached.Store(false)
			}
			c.access.Unlock()
			if n > 0 {
				return nil
			}
		} else {
			c.hasCached.Store(false)
			c.access.Unlock()
		}
	}
	if !c.responseWritten.Load() {
		if err := c.HandshakeSuccess(); err != nil {
			return err
		}
	}
	return c.session.ReadBuffer(buffer)
}

func (c *serverLazyConn) Write(p []byte) (int, error) {
	if !c.responseWritten.Load() {
		if err := c.HandshakeSuccess(); err != nil {
			return 0, err
		}
	}
	return c.session.Write(p)
}

func (c *serverLazyConn) WriteBuffer(buffer *buf.Buffer) error {
	if !c.responseWritten.Load() {
		if err := c.HandshakeSuccess(); err != nil {
			buffer.Release()
			return err
		}
	}
	return c.session.WriteBuffer(buffer)
}

func (c *serverLazyConn) Close() error {
	c.access.Lock()
	if c.cached != nil {
		c.cached.Release()
		c.cached = nil
		c.hasCached.Store(false)
	}
	c.access.Unlock()
	return c.session.Close()
}
