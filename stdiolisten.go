package main

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SenseUnit/dumbproxy/handler"
)

type stdioListener struct {
	addr      handler.DummyAddress
	mux       sync.Mutex
	yielded   bool
	closed    bool
	waitClose chan struct{}
}

func listenStdio(network, address string) (net.Listener, error) {
	if network != "stdio" {
		return nil, errors.New("only \"stdio\" network is supported by stdioListener")
	}
	return &stdioListener{
		addr:      handler.NewDummyAddress(network, address),
		waitClose: make(chan struct{}),
	}, nil
}

func (l *stdioListener) Accept() (net.Conn, error) {
	l.mux.Lock()
	if !l.yielded && !l.closed {
		defer l.mux.Unlock()
		conn, err := newStdioConn(l.addr, func() { l.Close() })
		if err != nil {
			return nil, err
		}
		l.yielded = true
		return conn, nil
	} else {
		l.mux.Unlock()
		<-l.waitClose
		return nil, net.ErrClosed
	}
}

func (l *stdioListener) Close() error {
	l.mux.Lock()
	defer l.mux.Unlock()
	if !l.closed {
		l.closed = true
		close(l.waitClose)
	}
	return nil
}

func (l *stdioListener) Addr() net.Addr {
	return l.addr
}

const (
	closedW = 1 << iota
	closedR
	calledCB
)

type stdioConn struct {
	addr       net.Addr
	clcb       func()
	closeState atomic.Uint32
}

func newStdioConn(address net.Addr, closeCallback func()) (*stdioConn, error) {
	return &stdioConn{
		addr: address,
		clcb: closeCallback,
	}, nil
}

func (_ *stdioConn) Read(b []byte) (n int, err error) {
	return os.Stdin.Read(b)
}

func (_ *stdioConn) ReadFrom(r io.Reader) (n int64, err error) {
	return os.Stdout.ReadFrom(r)
}

func (_ *stdioConn) WriteTo(w io.Writer) (n int64, err error) {
	return os.Stdin.WriteTo(w)
}

func (_ *stdioConn) Write(b []byte) (n int, err error) {
	return os.Stdout.Write(b)
}

func (c *stdioConn) Close() error {
	err1 := c.CloseRead()
	err2 := c.CloseWrite()
	return errors.Join(err1, err2)
}

func (c *stdioConn) CloseRead() error {
	defer func() {
		c.closeState.Or(closedR)
		c.handleClose()
	}()
	return os.Stdin.Close()
}

func (c *stdioConn) CloseWrite() error {
	defer func() {
		c.closeState.Or(closedW)
		c.handleClose()
	}()
	return os.Stdout.Close()
}

func (c *stdioConn) LocalAddr() net.Addr {
	return c.addr
}

func (c *stdioConn) RemoteAddr() net.Addr {
	return c.addr
}

func (_ *stdioConn) SetDeadline(t time.Time) error {
	err1 := os.Stdin.SetReadDeadline(t)
	err2 := os.Stdout.SetWriteDeadline(t)
	return errors.Join(err1, err2)
}

func (_ *stdioConn) SetReadDeadline(t time.Time) error {
	return os.Stdin.SetReadDeadline(t)
}

func (_ *stdioConn) SetWriteDeadline(t time.Time) error {
	return os.Stdout.SetWriteDeadline(t)
}

func (c *stdioConn) handleClose() {
	if c.closeState.CompareAndSwap(closedR|closedW, closedR|closedW|calledCB) {
		c.clcb()
	}
}

var _ io.ReaderFrom = new(stdioConn)
var _ io.WriterTo = new(stdioConn)
var _ io.ReadCloser = new(stdioConn)
var _ io.WriteCloser = new(stdioConn)
