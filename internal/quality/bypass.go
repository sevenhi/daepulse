package quality

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

// RelayPool runs unprivileged loopback TCP relays that mark outbound sockets with DSCP
// so router rules like `dscp(4) -> must_direct` bypass transparent proxying without sudo nft.
type RelayPool struct {
	ctx       context.Context
	cancel    context.CancelFunc
	dialer    net.Dialer
	mu        sync.Mutex
	listeners []net.Listener
	wg        sync.WaitGroup
}

func NewRelayPool(parent context.Context, dscp int) *RelayPool {
	ctx, cancel := context.WithCancel(parent)
	return &RelayPool{
		ctx:    ctx,
		cancel: cancel,
		dialer: net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   setDSCPControl(dscp),
		},
	}
}

func (p *RelayPool) Add(upstreamAddr string) (host string, port int, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", 0, err
	}
	p.mu.Lock()
	p.listeners = append(p.listeners, ln)
	p.mu.Unlock()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go p.pipe(conn, upstreamAddr)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, nil
}

func (p *RelayPool) pipe(src net.Conn, upstreamAddr string) {
	defer src.Close()
	dst, err := p.dialer.DialContext(p.ctx, "tcp", upstreamAddr)
	if err != nil {
		return
	}
	defer dst.Close()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(src, dst)
		if tc, ok := src.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
}

func (p *RelayPool) Close() {
	p.cancel()
	p.mu.Lock()
	lns := p.listeners
	p.listeners = nil
	p.mu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}
	p.wg.Wait()
}
