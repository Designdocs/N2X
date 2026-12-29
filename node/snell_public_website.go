package node

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Designdocs/N2X/api/panel"
	"github.com/Designdocs/N2X/common/netutil"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing/common/bufio"
	log "github.com/sirupsen/logrus"
)

// Optional web listeners yield to configured node listeners and the ArtX HTTPS
// redirect, including nodes that start later or change during a panel reload.
type publicSnellWebsites struct {
	mu       sync.Mutex
	port     int
	sites    map[*Controller]*publicSnellWebsite
	reserved map[*Controller][]string
	wanted   map[*Controller]panel.SnellWebsiteFallback
}

type publicSnellWebsite struct {
	listener net.Listener
	cancel   context.CancelFunc
	origin   panel.SnellWebsiteFallback
}

const snellWebsiteAcceptRetry = 100 * time.Millisecond

func newPublicSnellWebsites(port int) *publicSnellWebsites {
	return &publicSnellWebsites{
		port:     port,
		sites:    make(map[*Controller]*publicSnellWebsite),
		reserved: make(map[*Controller][]string),
		wanted:   make(map[*Controller]panel.SnellWebsiteFallback),
	}
}

func (m *publicSnellWebsites) stop(c *Controller) {
	if site := m.sites[c]; site != nil {
		site.cancel()
		_ = site.listener.Close()
		delete(m.sites, c)
	}
}

func (m *publicSnellWebsites) requiredAddresses(node *panel.NodeInfo, listenIP string) []string {
	if node == nil {
		return nil
	}
	var addresses []string
	if (node.Common != nil && node.Common.ServerPort == m.port) || (node.ArtX != nil && node.ArtX.PublicPort == m.port) {
		addresses = append(addresses, listenIP)
	}
	if hasHTTPSRedirectEndpoint(node) {
		// The redirect manager binds this port on every address.
		addresses = append(addresses, "")
	}
	if origin, _ := snellWebsiteOrigin(node.Snell); int(origin.ServerPort) == m.port {
		addresses = append(addresses, "127.0.0.1")
	}
	return addresses
}

func (m *publicSnellWebsites) blocked(host string) bool {
	ip := net.ParseIP(host)
	for _, addresses := range m.reserved {
		for _, address := range addresses {
			other := net.ParseIP(address)
			if address == "" || host == "" || ip.IsUnspecified() || other.IsUnspecified() || ip.Equal(other) {
				return true
			}
		}
	}
	return false
}

func (c *Controller) reservePublicWebPort(node *panel.NodeInfo) bool {
	m := c.publicWebsites
	if m == nil {
		return false
	}
	addresses := m.requiredAddresses(node, c.Options.ListenIP)
	if len(addresses) == 0 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reserved[c] = addresses
	for owner := range m.sites {
		if m.blocked(owner.Options.ListenIP) {
			m.stop(owner)
		}
	}
	return true
}

func (c *Controller) syncPublicWebsite(node *panel.NodeInfo) {
	m := c.publicWebsites
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.requiredAddresses(node, c.Options.ListenIP)) != 0 {
		delete(m.wanted, c)
		return
	}
	delete(m.reserved, c)
	var origin panel.SnellWebsiteFallback
	if node != nil {
		origin, _ = snellWebsiteOrigin(node.Snell)
	}
	if old := m.sites[c]; old != nil && old.origin != origin {
		m.stop(c)
	}
	if origin.ServerPort != 0 {
		m.wanted[c] = origin
	} else {
		delete(m.wanted, c)
	}
	for owner, target := range m.wanted {
		if m.sites[owner] == nil && !m.blocked(owner.Options.ListenIP) {
			m.start(owner, target)
		}
	}
}

func (m *publicSnellWebsites) start(c *Controller, origin panel.SnellWebsiteFallback) {
	address := net.JoinHostPort(c.Options.ListenIP, strconv.Itoa(m.port))
	listener, err := netutil.ListenTCP("tcp", address)
	if err != nil {
		if !errors.Is(err, syscall.EADDRINUSE) {
			log.WithError(err).Warnf("Cannot listen for Snell website on %s", address)
		}
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	site := &publicSnellWebsite{listener: listener, cancel: cancel, origin: origin}
	m.sites[c] = site
	go site.serve(ctx)
}

func (s *publicSnellWebsite) serve(ctx context.Context) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Running out of file descriptors is temporary. Returning here
			// would leave the port bound with nobody answering it.
			select {
			case <-ctx.Done():
				return
			case <-time.After(snellWebsiteAcceptRetry):
			}
			continue
		}
		go s.serveTLS(ctx, conn)
	}
}

// Relay only a TLS ClientHello for the configured website to the verified
// loopback HTTPS origin. The Snell protocol handler is never invoked here.
func (s *publicSnellWebsite) serveTLS(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var prefix bytes.Buffer
	var meta adapter.InboundContext
	if err := sniff.TLSClientHello(ctx, &meta, io.TeeReader(io.LimitReader(conn, 64<<10), &prefix)); err != nil || !strings.EqualFold(meta.Domain, s.origin.ServerName) {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	dialer := net.Dialer{Timeout: 3 * time.Second}
	origin, err := dialer.DialContext(ctx, "tcp", s.origin.Address())
	if err != nil {
		return
	}
	defer origin.Close()
	if _, err = prefix.WriteTo(origin); err != nil {
		return
	}
	_ = bufio.CopyConn(ctx, conn, origin)
}
