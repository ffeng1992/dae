/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

func newDNSListenerTestLogger() *logrus.Logger {
	log := logrus.New()
	log.SetOutput(io.Discard)
	return log
}

func TestDNSListenerStartReportsUDPBindFailure(t *testing.T) {
	blocker, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind blocker: %v", err)
	}
	defer func() { _ = blocker.Close() }()

	listener, err := NewDNSListener(newDNSListenerTestLogger(), blocker.LocalAddr().String(), nil)
	if err != nil {
		t.Fatalf("NewDNSListener: %v", err)
	}
	if err = listener.Start(); err == nil {
		_ = listener.Stop()
		t.Fatal("Start succeeded despite occupied UDP address")
	}
}

func TestDNSListenerImmediateStop(t *testing.T) {
	for i := range 50 {
		listener, err := NewDNSListener(newDNSListenerTestLogger(), "127.0.0.1:0", nil)
		if err != nil {
			t.Fatalf("NewDNSListener iteration %d: %v", i, err)
		}
		if err = listener.Start(); err != nil {
			t.Fatalf("Start iteration %d: %v", i, err)
		}
		if err = listener.Stop(); err != nil {
			t.Fatalf("Stop iteration %d: %v", i, err)
		}
	}
}

func TestDNSListenerTCPBindFailureRollsBackUDP(t *testing.T) {
	tcpBlocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind TCP blocker: %v", err)
	}
	defer func() { _ = tcpBlocker.Close() }()

	addr := tcpBlocker.Addr().String()
	listener, err := NewDNSListener(newDNSListenerTestLogger(), "tcp+udp://"+addr, nil)
	if err != nil {
		t.Fatalf("NewDNSListener: %v", err)
	}
	if err = listener.Start(); err == nil {
		_ = listener.Stop()
		t.Fatal("Start succeeded despite occupied TCP address")
	}

	udpProbe, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("UDP listener was not rolled back: %v", err)
	}
	_ = udpProbe.Close()
}

func TestDNSListenerDrainStopsTCPAdmissionWhileUDPIsInFlight(t *testing.T) {
	listener, err := NewDNSListener(newDNSListenerTestLogger(), "tcp+udp://127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", listener.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()

	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	handler := dnsmessage.HandlerFunc(func(w dnsmessage.ResponseWriter, req *dnsmessage.Msg) {
		arrived <- struct{}{}
		<-release
		_ = w.WriteMsg(new(dnsmessage.Msg).SetReply(req))
	})
	listener.tcpLn, listener.udpConn = tcp, udp
	listener.tcpServer = &dnsmessage.Server{Listener: tcp, Handler: handler}
	listener.udpServer = &dnsmessage.Server{PacketConn: udp, Handler: handler}
	if err := listener.activateServer(listener.udpServer, "UDP"); err != nil {
		t.Fatal(err)
	}
	if err := listener.activateServer(listener.tcpServer, "TCP"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		releaseOnce.Do(func() { close(release) })
		_ = listener.Stop()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	replies := make(chan error, 2)
	for _, network := range []string{"udp", "tcp"} {
		go func() {
			req := new(dnsmessage.Msg).SetQuestion("held.example.", dnsmessage.TypeA)
			reply, _, err := (&dnsmessage.Client{Net: network}).ExchangeContext(ctx, req, tcp.Addr().String())
			if err == nil && (reply.Id != req.Id || reply.Rcode != dnsmessage.RcodeSuccess) {
				replies <- io.ErrUnexpectedEOF
				return
			}
			replies <- err
		}()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-ctx.Done():
			t.Fatal("both transports must admit the test queries")
		}
	}

	drained := make(chan error, 1)
	go func() { drained <- listener.stop(ctx) }()
	admissionDeadline := time.Now().Add(time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", tcp.Addr().String(), 50*time.Millisecond)
		if err != nil {
			break
		}
		_ = conn.Close()
		if time.Now().After(admissionDeadline) {
			t.Fatal("TCP admission stayed open while UDP was draining")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-drained:
		t.Fatalf("listener stopped before the admitted queries finished: %v", err)
	default:
	}
	releaseOnce.Do(func() { close(release) })
	for range 2 {
		if err := <-replies; err != nil {
			t.Fatalf("admitted query did not receive its reply: %v", err)
		}
	}
	if err := <-drained; err != nil {
		t.Fatalf("listener did not drain: %v", err)
	}
}

// singleConnDNSListener gives the DNS server a connection whose write blocks
// until the peer reads. No packet timing or kernel buffer sizes are involved.
type singleConnDNSListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *singleConnDNSListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *singleConnDNSListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *singleConnDNSListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func TestDNSListenerDrainCancellationReleasesTCPWrite(t *testing.T) {
	server, client := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	listener, err := NewDNSListener(newDNSListenerTestLogger(), "tcp://127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	stream := &singleConnDNSListener{conns: make(chan net.Conn, 1), closed: make(chan struct{})}
	stream.conns <- server
	tcp := &dnsTCPListener{Listener: stream}
	started := make(chan struct{})
	done := make(chan error, 1)
	listener.tcpLn = tcp
	listener.tcpServer = &dnsmessage.Server{
		Listener: tcp,
		Handler: dnsmessage.HandlerFunc(func(w dnsmessage.ResponseWriter, req *dnsmessage.Msg) {
			close(started)
			done <- w.WriteMsg(new(dnsmessage.Msg).SetReply(req))
		}),
	}
	if err := listener.activateServer(listener.tcpServer, "TCP"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Stop() })

	wait, stopWaiting := context.WithTimeout(t.Context(), 3*time.Second)
	defer stopWaiting()
	deadline, _ := wait.Deadline()
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := (&dnsmessage.Conn{Conn: client}).WriteMsg(new(dnsmessage.Msg).SetQuestion("held.example.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-wait.Done():
		t.Fatal("DNS handler did not start")
	}
	ctx, cancel := context.WithCancel(wait)
	cancel()
	if err := listener.drain(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("drain returned %v, want context.Canceled", err)
	}
	// Keep the peer idle until the server reports that the write was aborted.
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write returned %v, want a deadline error", err)
		}
	case <-wait.Done():
		t.Fatal("write remained blocked after drain cancellation")
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("connection remained open after drain cancellation: %v", err)
	}
	tcp.mu.Lock()
	defer tcp.mu.Unlock()
	if len(tcp.conns) != 0 {
		t.Fatal("closed TCP DNS session remains registered")
	}
}
