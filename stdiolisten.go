package main

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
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
		addr: handler.NewDummyAddress(network, address),
		waitClose: make(chan struct{}),
	}, nil
}

func (l *stdioListener) Accept() (net.Conn, error) {
	l.mux.Lock()
	if !l.yielded && !l.closed {
		defer l.mux.Unlock()
		conn, err := newStdioConn(l.addr)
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

type stdioConn struct {
	addr net.Addr
}

func newStdioConn(address net.Addr) (stdioConn, error) {
	return stdioConn{address}, nil
}

func (c stdioConn) Read(b []byte) (n int, err error) {
	return os.Stdin.Read(b)
}

func (c stdioConn) ReadFrom(r io.Reader) (n int64, err error) {
	return os.Stdout.ReadFrom(r)
}

func (c stdioConn) WriteTo(w io.Writer) (n int64, err error) {
	return os.Stdin.WriteTo(w)
}

func (c stdioConn) Write(b []byte) (n int, err error) {
	return os.Stdout.Write(b)
}

func (c stdioConn) Close() error {
	err1 := os.Stdin.Close()
	err2 := os.Stdout.Close()
	return errors.Join(err1, err2)
}

func (c stdioConn) CloseRead() error {
	return os.Stdin.Close()
}

func (c stdioConn) CloseWrite() error {
	return os.Stdout.Close()
}

func (c stdioConn) LocalAddr() net.Addr {
	return c.addr
}

func (c stdioConn) RemoteAddr() net.Addr {
	return c.addr
}

func (c stdioConn) SetDeadline(t time.Time) error {
	err1 := os.Stdin.SetReadDeadline(t)
	err2 := os.Stdout.SetWriteDeadline(t)
	return errors.Join(err1, err2)
}

func (c stdioConn) SetReadDeadline(t time.Time) error {
	return os.Stdin.SetReadDeadline(t)
}

func (c stdioConn) SetWriteDeadline(t time.Time) error {
	return os.Stdout.SetWriteDeadline(t)
}

var _ io.ReaderFrom = stdioConn{}
var _ io.WriterTo = stdioConn{}
var _ io.ReadCloser = stdioConn{}
var _ io.WriteCloser = stdioConn{}
