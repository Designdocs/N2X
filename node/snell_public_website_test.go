package node

import (
	"context"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/Designdocs/N2X/api/panel"
	"github.com/Designdocs/N2X/conf"
)

func TestPublicSnellWebsiteYieldsToArtXRedirect(t *testing.T) {
	free, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()

	sites := newPublicSnellWebsites(port)
	snell := &Controller{Options: &conf.Options{ListenIP: "127.0.0.1"}, publicWebsites: sites}
	artx := &Controller{Options: &conf.Options{ListenIP: "127.0.0.1"}, publicWebsites: sites}
	snell.syncPublicWebsite(&panel.NodeInfo{Type: "snell", Snell: &panel.SnellNode{
		WebsiteFallback: &panel.SnellWebsiteFallback{ServerName: "site.example", ServerPort: 50443},
	}})
	defer snell.syncPublicWebsite(nil)
	if sites.sites[snell] == nil {
		t.Fatal("website did not take the free port")
	}

	node := &panel.NodeInfo{Type: "artx", ArtX: &panel.ArtXNode{PublicHost: "artx.example", PublicPort: 8443}}
	if !artx.reservePublicWebPort(node) || sites.sites[snell] != nil {
		t.Fatal("website kept the port the ArtX redirect needs")
	}
	redirect, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("redirect cannot bind: %v", err)
	}
	artx.syncPublicWebsite(node)
	if sites.sites[snell] != nil {
		t.Fatal("website returned while the redirect is configured")
	}
	redirect.Close()
	artx.syncPublicWebsite(nil)
	if sites.sites[snell] == nil {
		t.Fatal("website did not return after the ArtX node closed")
	}
}

type flakyListener struct {
	net.Listener
	calls int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.calls++
	if l.calls == 1 {
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return nil, net.ErrClosed
}

func TestPublicSnellWebsiteSurvivesTemporaryAcceptError(t *testing.T) {
	listener := &flakyListener{}
	done := make(chan struct{})
	go func() {
		(&publicSnellWebsite{listener: listener}).serve(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop after the listener closed")
	}
	if listener.calls != 2 {
		t.Fatalf("accept called %d times, want a retry after the temporary error", listener.calls)
	}
}
